/**********************************************************************

  iseq_code.c - encoder and decoder of the variable length instructions

  See iseq_code.h for the format.

**********************************************************************/

#include "ruby/internal/config.h"

#include "internal.h"
#include "internal/gc.h"
#include "ruby/st.h"
#include "vm_core.h"
#include "iseq.h"
#include "builtin.h"
#include "iseq_code.h"
#include "ractor_core.h"

#include "insns.inc"
#include "insns_info.inc"

#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <unistd.h>

STATIC_ASSERT(iseq_insn_max, VM_INSTRUCTION_SIZE <= ISEQ_INSN_MAX);

/* Segments.  Freed pieces are only reused by requests of the same size.  A free
 * piece holds the address of the next one in its first bytes; pieces too small
 * for that are not reused.  Frees happen during sweep, so the bookkeeping only
 * uses plain malloc. */
struct size_class {
    size_t size;
    char *pieces;
    struct size_class *next;
};
#define SIZE_CLASS_BUCKETS 4096
struct segment {
    struct rb_segment_header *blocks; /* newest first, which is where allocation happens */
    size_t next_block_size, live;
    struct size_class *freed[SIZE_CLASS_BUCKETS];
};
static struct segment segments[ISEQ_SEGMENT_COUNT];
static rb_atomic_t segment_locked;
char *rb_vm_memo_base;
bool rb_vm_strip_debug;

#define SEGMENT_MAGIC 0x53514552u /* "REQS" */
#define SEGMENT_FIRST_BLOCK ((size_t)64 << 10)
#define SEGMENT_LARGEST_STEP ((size_t)16 << 20) /* blocks double up to this */
#define SEGMENT_HEADER_SIZE ((sizeof(struct rb_segment_header) + 15) & ~(size_t)15)
/* a VALUE operand has 31 bits for its slot index */
#define MEMO_REACH ((uintptr_t)1 << 34)
STATIC_ASSERT(memo_reach, sizeof(void *) == 8);

static void
segment_lock(void)
{
    while (RB_UNLIKELY(RUBY_ATOMIC_EXCHANGE(segment_locked, 1))) sched_yield();
}

static void
segment_unlock(void)
{
    RUBY_ATOMIC_SET(segment_locked, 0);
}

static void
segment_report(void)
{
    static const char *const names[] = {"code", "memo", "debug"};
    for (int i = 0; i < ISEQ_SEGMENT_COUNT; i++) {
        size_t blocks = 0, size = 0, used = 0;
        for (const struct rb_segment_header *h = segments[i].blocks; h; h = h->next) {
            blocks++;
            size += h->size;
            used += h->used;
        }
        fprintf(stderr, "segment %-5s blocks=%zu size=%zu used=%zu live=%zu\n",
                names[i], blocks, size, used, segments[i].live);
    }
}

static void
segments_init(void)
{
    for (int i = 0; i < ISEQ_SEGMENT_COUNT; i++) {
        segments[i].next_block_size = SEGMENT_FIRST_BLOCK;
    }
    /* a fork must not catch another thread holding the lock */
    pthread_atfork(segment_lock, segment_unlock, segment_unlock);
    const char *strip = getenv("RUBY_STRIP_DEBUG");
    rb_vm_strip_debug = strip && *strip == '1';
    if (getenv("RUBY_SEGMENT_STATS")) atexit(segment_report);
}

static void *
block_map(void *hint, size_t size, int flags)
{
    void *p = mmap(hint, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | flags, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static bool
memo_reachable_p(const void *p, size_t size)
{
    /* unsigned, as the base wraps below zero when the first block is mapped low */
    return (uintptr_t)p - (uintptr_t)rb_vm_memo_base <= MEMO_REACH - size;
}

/* The first memo block is wherever the kernel puts it, with the base half the
 * reach below, so that later ones can be on either side. */
static void *
memo_block_map(size_t size)
{
    char *p = block_map(NULL, size, 0);
    if (!rb_vm_memo_base) {
        if (p) rb_vm_memo_base = (char *)((uintptr_t)p - MEMO_REACH / 2);
        return p;
    }
    if (p && memo_reachable_p(p, size)) return p;
    if (p) munmap(p, size);

#ifdef MAP_FIXED_NOREPLACE
    char *const middle = rb_vm_memo_base + MEMO_REACH / 2;
    for (size_t step = (size_t)64 << 20; step < MEMO_REACH / 2; step += (size_t)64 << 20) {
        for (int side = -1; side <= 1; side += 2) {
            p = block_map(middle + side * (ptrdiff_t)step, size, MAP_FIXED_NOREPLACE);
            if (p && memo_reachable_p(p, size)) return p;
            if (p) munmap(p, size);
        }
    }
#endif
    return NULL;
}

/* Add a block with room for size bytes.  Called with the lock held. */
static bool
segment_grow(enum rb_segment_kind kind, size_t size)
{
    struct segment *s = &segments[kind];
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t bytes = s->next_block_size;
    if (bytes < size + SEGMENT_HEADER_SIZE) {
        bytes = (size + SEGMENT_HEADER_SIZE + page - 1) & ~(page - 1);
    }

    struct rb_segment_header *h = kind == ISEQ_SEGMENT_MEMO ? memo_block_map(bytes) : block_map(NULL, bytes, 0);
    if (!h) return false;
    *h = (struct rb_segment_header){
        .magic = SEGMENT_MAGIC,
        .kind = (uint32_t)kind,
        .size = bytes,
        .used = SEGMENT_HEADER_SIZE,
        .next = s->blocks,
    };
    s->blocks = h;
    if (s->next_block_size < SEGMENT_LARGEST_STEP) s->next_block_size *= 2;
    return true;
}

static inline size_t
segment_size(enum rb_segment_kind kind, size_t size)
{
    /* code starts at an even address: frames tag it, see CFP_CODE_TAG */
    return kind == ISEQ_SEGMENT_CODE ? (size + 1) & ~(size_t)1 : (size + 7) & ~(size_t)7;
}

static struct size_class *
segment_class(struct segment *s, size_t size, bool create)
{
    struct size_class **bucket = &s->freed[size % SIZE_CLASS_BUCKETS];
    for (struct size_class *c = *bucket; c; c = c->next) {
        if (c->size == size) return c;
    }
    if (!create) return NULL;
    struct size_class *c = malloc(sizeof(*c));
    if (c) {
        *c = (struct size_class){ .size = size, .next = *bucket };
        *bucket = c;
    }
    return c;
}

void *
rb_segment_alloc(enum rb_segment_kind kind, size_t size)
{
    struct segment *s = &segments[kind];
    size = segment_size(kind, size);
    char *ptr = NULL;

    segment_lock();
    struct size_class *c = size ? segment_class(s, size, false) : NULL;
    if (c && c->pieces) {
        ptr = c->pieces;
        memcpy(&c->pieces, ptr, sizeof(char *));
    }
    else if ((s->blocks && size <= s->blocks->size - s->blocks->used) || segment_grow(kind, size)) {
        ptr = (char *)s->blocks + s->blocks->used;
        s->blocks->used += size;
    }
    if (ptr) s->live += size;
    segment_unlock();
    if (!ptr) rb_memerror();
    return ptr;
}

void
rb_segment_free(enum rb_segment_kind kind, void *ptr, size_t size)
{
    struct segment *s = &segments[kind];
    size = segment_size(kind, size);
    if (!size) return;

    segment_lock();
    struct size_class *c = size >= sizeof(char *) ? segment_class(s, size, true) : NULL;
    if (c) {
        /* code pieces are not aligned */
        memcpy(ptr, &c->pieces, sizeof(char *));
        c->pieces = ptr;
    }
    s->live -= size;
    segment_unlock();
}

bool
rb_segment_has_p(enum rb_segment_kind kind, const void *ptr)
{
    const char *p = ptr;
    bool found = false;

    segment_lock();
    for (const struct rb_segment_header *h = segments[kind].blocks; h && !found; h = h->next) {
        found = p >= (const char *)h && p < (const char *)h + h->size;
    }
    segment_unlock();
    return found;
}

int64_t
rb_iseq_memo_index(const struct rb_iseq_constant_body *body)
{
    /* not the start: whether there is a catch table slot there can differ
     * between the iseq dumped and the one loaded from it */
    return ((char *)body->memo_end - rb_vm_memo_base) / (int64_t)sizeof(VALUE);
}

#if OPT_DIRECT_THREADED_CODE
int rb_iseq_opcode_bias;
int16_t rb_iseq_insn_opcode[2][ISEQ_INSN_MAX];
uint16_t rb_iseq_opcode_insn[0x10000];
#endif

/* The space of rb_iseq_address_p().  Slots are handed out a holder's worth at a
 * time to a Ractor, so that a holder's objects are mostly one Ractor's. */
char *rb_iseq_space;
VALUE rb_iseq_holders[RB_ISEQ_HOLDER_COUNT];
static rb_atomic_t iseq_holder_count;
static size_t iseq_space_committed; /* under segment_lock */

STATIC_ASSERT(iseq_slot_size, offsetof(struct rb_iseq_struct, body) +
              sizeof(struct rb_iseq_body_and_parent_link) + sizeof(uint8_t *) <= RB_ISEQ_SLOT_BYTES);

static const rb_data_type_t iseq_holder_type = {
    "ruby/iseq_holder",
    { rb_gc_iseq_holder_mark, RUBY_TYPED_NEVER_FREE, NULL, rb_gc_iseq_holder_compact, },
    0, 0, RUBY_TYPED_FREE_IMMEDIATELY | RUBY_TYPED_WB_PROTECTED
};

static void
iseq_space_init(void)
{
    void *p = mmap(NULL, RB_ISEQ_SPACE_BYTES, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) rb_bug("cannot reserve addresses for iseqs");
    rb_iseq_space = p;
}

static bool
iseq_space_commit(size_t bytes)
{
    bool ok = true;
    segment_lock();
    while (ok && iseq_space_committed < bytes) {
        const size_t step = iseq_space_committed ? iseq_space_committed : SEGMENT_FIRST_BLOCK;
        ok = mprotect(rb_iseq_space + iseq_space_committed, step, PROT_READ | PROT_WRITE) == 0;
        if (ok) iseq_space_committed += step;
    }
    segment_unlock();
    return ok;
}

/* A zeroed slot, which the holder skips until its flags are set */
struct rb_iseq_struct *
rb_iseq_slot_alloc(void)
{
    rb_ractor_t *const r = GET_RACTOR();

    while (r->iseq_slot_next == r->iseq_slot_end) {
        const size_t holder = RUBY_ATOMIC_FETCH_ADD(iseq_holder_count, 1);
        const size_t first = holder * RB_ISEQ_HOLDER_SLOTS;
        if (holder >= RB_ISEQ_HOLDER_COUNT ||
            !iseq_space_commit((first + RB_ISEQ_HOLDER_SLOTS) * RB_ISEQ_SLOT_BYTES)) {
            rb_memerror();
        }
        VALUE obj = TypedData_Wrap_Struct(0, &iseq_holder_type, rb_iseq_space + first * RB_ISEQ_SLOT_BYTES);
        RB_OBJ_SET_SHAREABLE(obj);
        rb_iseq_holders[holder] = obj;
        /* this may have run other Ruby threads, which then took a run too */
        if (r->iseq_slot_next == r->iseq_slot_end) {
            r->iseq_slot_next = first;
            r->iseq_slot_end = first + RB_ISEQ_HOLDER_SLOTS;
        }
    }
    return (struct rb_iseq_struct *)(rb_iseq_space + r->iseq_slot_next++ * RB_ISEQ_SLOT_BYTES);
}

void
rb_iseq_holder_mark_and_move(const struct rb_gc_mark_ctx *ctx, void *first, bool reference_updating)
{
    for (int i = 0; i < RB_ISEQ_HOLDER_SLOTS; i++) {
        rb_iseq_t *iseq = (rb_iseq_t *)((char *)first + i * RB_ISEQ_SLOT_BYTES);
        if (iseq->flags) rb_iseq_mark_and_move(ctx, iseq, reference_updating);
    }
}

/* The holders are the only roots of what ISeqs refer to */
void
rb_iseq_space_mark(void)
{
    const size_t count = RUBY_ATOMIC_LOAD(iseq_holder_count);
    for (size_t i = 0; i < count && i < RB_ISEQ_HOLDER_COUNT; i++) {
        if (rb_iseq_holders[i]) rb_gc_mark(rb_iseq_holders[i]);
    }
}

/* Call func with every ISeq there is.  The others must be stopped. */
void
rb_iseq_each(void (*func)(rb_iseq_t *iseq, void *data), void *data)
{
    for (size_t h = 0; h < RUBY_ATOMIC_LOAD(iseq_holder_count) && h < RB_ISEQ_HOLDER_COUNT; h++) {
        if (!rb_iseq_holders[h]) continue;
        for (int i = 0; i < RB_ISEQ_HOLDER_SLOTS; i++) {
            rb_iseq_t *iseq = (rb_iseq_t *)(rb_iseq_space + (h * RB_ISEQ_HOLDER_SLOTS + i) * RB_ISEQ_SLOT_BYTES);
            if (iseq->flags) func(iseq, data);
        }
    }
}

/* Must run before any iseq is compiled. */
void
rb_vm_encoded_insn_data_table_init(void)
{
    segments_init();
    iseq_space_init();
#if OPT_DIRECT_THREADED_CODE
    const int *const *offsets = rb_vm_insn_offset_tables();
    int min = offsets[0][0], max = offsets[0][0];
    for (int wide = 0; wide < 2; wide++) {
        for (int i = 0; i < VM_INSTRUCTION_SIZE; i++) {
            if (offsets[wide][i] < min) min = offsets[wide][i];
            if (offsets[wide][i] > max) max = offsets[wide][i];
        }
    }
    /* opcodes count from the middle of the handlers, to reach 64KB of them */
    if (max - min > UINT16_MAX) {
        rb_bug("instruction handlers span %d bytes, too far for two byte opcodes", max - min);
    }
    rb_iseq_opcode_bias = min - INT16_MIN;

    static bool used[0x10000];
    for (int wide = 0; wide < 2; wide++) {
        for (int i = 0; i < VM_INSTRUCTION_SIZE; i++) {
            const int16_t opcode = (int16_t)(offsets[wide][i] - rb_iseq_opcode_bias);
            rb_iseq_insn_opcode[wide][i] = opcode;
            /* instructions without a wide handler use the plain one */
            if (wide && offsets[wide][i] == offsets[0][i]) continue;
            if (used[(uint16_t)opcode]) rb_bug("%s shares its handler with %s", insn_name(i), insn_name(rb_iseq_opcode_insn[(uint16_t)opcode]));
            used[(uint16_t)opcode] = true;
            rb_iseq_opcode_insn[(uint16_t)opcode] = (uint16_t)i;
        }
    }
#endif
}

/* Bytes of an operand which is not escaped. */
static inline unsigned int
operand_width(char type)
{
    switch (type) {
      case TS_NUM:
      case TS_LINDEX:
        return ISEQ_NUM_WIDTH;
      case TS_OFFSET:
        return ISEQ_WORD_WIDTH;
      case TS_SHAPE:
        return ISEQ_SHAPE_WIDTH;
      case TS_JITCELL:
        return ISEQ_SLOT_WIDTH;
      default:
        return ISEQ_DISP_WIDTH;
    }
}

/* What the escape of an operand adds. */
static inline unsigned int
escape_width(char type)
{
    return type == TS_NUM || type == TS_LINDEX || type == TS_OFFSET ?
        ISEQ_ESCAPE_WIDTH : ISEQ_DISP_ESCAPE_WIDTH;
}

/* Length of the operand of the given type starting at p. */
static inline unsigned int
operand_len(const rb_code_t *p, char type)
{
    const unsigned int width = operand_width(type);
    bool escaped;

    switch (type) {
      case TS_SHAPE:
      case TS_JITCELL:
        escaped = false;
        break;
      case TS_NUM:
      case TS_LINDEX:
        escaped = p[0] == UINT8_MAX;
        break;
      case TS_OFFSET:
        escaped = p[0] == UINT8_MAX && p[1] == UINT8_MAX;
        break;
      default:
        escaped = p[0] == ISEQ_DISP_ESCAPE;
    }
    return escaped ? width + escape_width(type) : width;
}

/* wide says whether any operand is escaped */
static inline void
write_opcode(rb_code_t *pc, int insn, int wide)
{
#if OPT_DIRECT_THREADED_CODE
    const int16_t opcode = rb_iseq_insn_opcode[wide][insn];
#else
    const int16_t opcode = (int16_t)insn;
#endif
    memcpy(pc, &opcode, sizeof(opcode));
}

void
rb_iseq_insn_write(rb_code_t *pc, int insn)
{
    int wide = 0;

#if OPT_DIRECT_THREADED_CODE
    const char *types = insn_op_types(rb_vm_insn_decode(insn));
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; types[i]; i++) {
        const unsigned int len = operand_len(p, types[i]);
        if (len != operand_width(types[i])) wide = 1;
        p += len;
    }
#endif
    write_opcode(pc, insn, wide);
}

unsigned int
rb_iseq_insn_bytesize_as(const rb_code_t *pc, int insn)
{
    const char *types = insn_op_types(insn);
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; types[i]; i++) {
        p += operand_len(p, types[i]);
    }
    return (unsigned int)(p - pc);
}

unsigned int
rb_iseq_insn_bytesize(const rb_code_t *pc)
{
    return rb_iseq_insn_bytesize_as(pc, rb_iseq_bare_insn(pc));
}

const VALUE *
rb_iseq_literal_slot(const char *memo, const rb_code_t *pc, int n)
{
    const char *types = insn_op_types(rb_iseq_bare_insn(pc));
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; i < n; i++) {
        p += operand_len(p, types[i]);
    }

    if (types[n] == TS_JITCELL) return rb_code_cell(&p);

    int64_t v = rb_code_disp(&p);
    if (types[n] == TS_VALUE || types[n] == TS_ISEQ) {
        if (v & 1) return NULL; /* inline special constant */
        v >>= 1;
    }
    return rb_code_memo_ref(memo, v);
}

/* Only enter's JIT slot is an absolute slot number. */
void
rb_iseq_code_relocate(rb_code_t *pc, int insn, int64_t delta)
{
    const char *types = insn_op_types(insn);
    rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; types[i]; i++) {
        if (types[i] == TS_JITCELL) {
            uint32_t v;
            memcpy(&v, p, sizeof(v));
            v += (uint32_t)delta;
            memcpy(p, &v, sizeof(v));
        }
        p += operand_len(p, types[i]);
    }
}

VALUE
rb_iseq_operand(const char *memo, const rb_code_t *pc, int n)
{
    const char *types = insn_op_types(rb_iseq_bare_insn(pc));
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; i < n; i++) {
        p += operand_len(p, types[i]);
    }

    switch (types[n]) {
      case TS_OFFSET:
        return (VALUE)rb_code_sint(&p);
      case TS_VALUE:
      case TS_ISEQ:
        return rb_code_value(&p, memo);
      case TS_CDHASH:
      case TS_ID:
      case TS_BUILTIN:
      case TS_FUNCPTR:
        return rb_code_literal(&p, memo);
      case TS_IC:
      case TS_IVC:
      case TS_ICVARC:
      case TS_CALLDATA:
        return (VALUE)rb_code_ref(&p, memo);
      case TS_JITCELL:
        return (VALUE)rb_code_cell(&p);
      case TS_SHAPE:
        return (VALUE)rb_code_shape(&p);
      case TS_NUM:
      case TS_LINDEX:
        return (VALUE)rb_code_num(&p);
      default:
        rb_bug("rb_iseq_operand: unknown operand type %c", types[n]);
    }
}

/* encoding */

/*
 * Code is written as instructions are added.  What is not known yet is noted
 * as a fixup and patched in afterwards: memo slots, for which a byte is
 * reserved, and jump distances, for which a word is.  Those which turn out not
 * to fit get an escape, moving the code after them.
 */
enum fixup_kind {
    FIXUP_TARGET,       /* v is an instruction index */
    FIXUP_CELL,         /* enter's JIT slot: v is a raw literal slot */
    FIXUP_RAW,          /* v is a raw literal slot */
    FIXUP_OBJECT,       /* v is an object literal slot */
    FIXUP_OBJECT_VALUE, /* the same, for a VALUE operand */
    FIXUP_CALL_DATA,    /* v is an index */
    FIXUP_IS_ENTRY,     /* v is a byte offset in is_entries */
};

struct builder_fixup {
    unsigned int at;   /* where in the code the operand is */
    unsigned int v;
    unsigned int insn; /* index of the instruction it belongs to */
    uint16_t insn_id;
    uint8_t kind;
    uint8_t wide;      /* needs an escape */
};

struct literal_pool {
    VALUE *values;
    uintptr_t *keys;
    unsigned int size;
    st_table *index; /* only once the pool is big */
};

struct rb_iseq_builder {
    rb_code_t *code;
    unsigned int *insn_pos;
    unsigned int *shift; /* scratch for widening jumps */
    struct builder_fixup *fixups;
    struct literal_pool pools[2];
    unsigned int insn_count, fixup_count;
    unsigned int max_insns, max_operands;
    unsigned int code_size;

    /* the instruction being added */
    const char *types;
    unsigned int operand_index;
    uint16_t insn_id;

    /* offsets in the block, set by layout */
    size_t is_entries_offset, call_data_offset, pool_offset[2], prefix_size;
};

/* no operand takes more, escaped or not */
#define MAX_OPERAND_BYTES (ISEQ_SHAPE_WIDTH + ISEQ_SLOT_WIDTH + ISEQ_ESCAPE_WIDTH)

#define LINEAR_POOL_MAX 16

/* The builder and its arrays live in one temporary buffer, on the stack when
 * small, which the GC scans
 * conservatively: that pins the literals until they are written out. */
size_t
rb_iseq_builder_memsize(unsigned int max_insns, unsigned int max_operands)
{
    return sizeof(struct rb_iseq_builder) +
        (size_t)max_insns * ISEQ_OPCODE_WIDTH + (size_t)max_operands * MAX_OPERAND_BYTES +
        ((size_t)max_insns + 1) * 2 * sizeof(unsigned int) +
        (size_t)max_operands * sizeof(struct builder_fixup) +
        (size_t)max_operands * 2 * (sizeof(VALUE) + sizeof(uintptr_t)) +
        64;
}

struct rb_iseq_builder *
rb_iseq_builder_init(void *memory, unsigned int max_insns, unsigned int max_operands)
{
    char *p = memory;

    /* The arrays are written before they are read.  What the GC finds in the
     * rest of them can at worst pin an object. */
    struct rb_iseq_builder *b = (struct rb_iseq_builder *)p;
    memset(b, 0, sizeof(*b));
    p += sizeof(*b);
#define CARVE(field, type, n) \
    p = (char *)(((uintptr_t)p + 7) & ~(uintptr_t)7); field = (type *)p; p += (size_t)(n) * sizeof(type)
    for (int i = 0; i < 2; i++) {
        CARVE(b->pools[i].values, VALUE, max_operands);
        CARVE(b->pools[i].keys, uintptr_t, max_operands);
    }
    CARVE(b->fixups, struct builder_fixup, max_operands);
    CARVE(b->insn_pos, unsigned int, max_insns + 1);
    CARVE(b->shift, unsigned int, max_insns + 1);
    CARVE(b->code, rb_code_t, (size_t)max_insns * ISEQ_OPCODE_WIDTH + (size_t)max_operands * MAX_OPERAND_BYTES);
#undef CARVE
    b->max_insns = max_insns;
    b->max_operands = max_operands;
    return b;
}

void
rb_iseq_builder_free(struct rb_iseq_builder *b, VALUE *tmpbuf)
{
    for (int i = 0; i < 2; i++) {
        if (b->pools[i].index) st_free_table(b->pools[i].index);
    }
    rb_free_tmp_buffer(tmpbuf);
}

/* Write v as an operand of the given type, escaped or not. */
static inline void
write_operand(rb_code_t *p, uint64_t v, char type, bool escaped)
{
    const unsigned int base_width = operand_width(type);

    if (escaped) {
        if (base_width == ISEQ_DISP_WIDTH && escape_width(type) == ISEQ_DISP_ESCAPE_WIDTH) {
            const uint32_t w = (uint32_t)v;
            p[0] = ISEQ_DISP_ESCAPE;
            memcpy(p + base_width, &w, sizeof(w));
        }
        else {
            memset(p, 0xff, base_width);
            memcpy(p + base_width, &v, sizeof(v));
        }
    }
    else if (base_width == ISEQ_NUM_WIDTH) { /* or a displacement */
        p[0] = (rb_code_t)v;
    }
    else if (base_width == ISEQ_SLOT_WIDTH) {
        const uint32_t w = (uint32_t)v;
        memcpy(p, &w, sizeof(w));
    }
    else {
        const uint16_t w = (uint16_t)v;
        memcpy(p, &w, sizeof(w));
    }
}

void
rb_iseq_builder_insn(struct rb_iseq_builder *b, int insn)
{
    RUBY_ASSERT(b->insn_count < b->max_insns);
    b->insn_pos[b->insn_count++] = b->code_size;
    b->insn_id = (uint16_t)insn;
    b->types = insn_op_types(insn);
    b->operand_index = 0;
    write_opcode(b->code + b->code_size, insn, 0);
    b->code_size += ISEQ_OPCODE_WIDTH;
}

/* The type of the next operand. */
static inline char
next_type(struct rb_iseq_builder *b)
{
    return b->types[b->operand_index++];
}

/* The width needed by an operand of the given type to hold v. */
static inline unsigned int
needed_width(uint64_t v, char type)
{
    const unsigned int base_width = operand_width(type);
    const int64_t s = (int64_t)v;
    bool fits;

    switch (type) {
      case TS_NUM:
      case TS_LINDEX:
        fits = v < UINT8_MAX;
        break;
      case TS_OFFSET:
        fits = s >= INT16_MIN && s <= INT16_MAX && s != -1;
        break;
      default: /* a memo operand */
        fits = s > INT8_MIN && s <= INT8_MAX;
    }
    return fits ? base_width : base_width + escape_width(type);
}

/* An operand whose value is already known. */
static inline void
builder_number(struct rb_iseq_builder *b, uint64_t v)
{
    const char type = next_type(b);
    const unsigned int base_width = operand_width(type);
    const unsigned int width = needed_width(v, type);
    if (UNLIKELY(width != base_width)) {
        write_opcode(b->code + b->insn_pos[b->insn_count - 1], b->insn_id, 1);
    }
    write_operand(b->code + b->code_size, v, type, width != base_width);
    b->code_size += width;
}

static inline void
builder_fixup(struct rb_iseq_builder *b, enum fixup_kind kind, unsigned int v)
{
    RUBY_ASSERT(b->fixup_count < b->max_operands);
    const unsigned int width = operand_width(next_type(b));
    RUBY_ASSERT(width == (kind == FIXUP_TARGET ? ISEQ_WORD_WIDTH :
                          kind == FIXUP_CELL ? ISEQ_SLOT_WIDTH : ISEQ_DISP_WIDTH));
    b->fixups[b->fixup_count++] = (struct builder_fixup){
        .at = b->code_size, .v = v, .insn = b->insn_count - 1, .insn_id = b->insn_id, .kind = kind,
    };
    b->code_size += width;
}

void
rb_iseq_builder_shape(struct rb_iseq_builder *b)
{
    const unsigned int width = operand_width(next_type(b));
    memset(b->code + b->code_size, 0, width); /* for rb_iseq_shape_sync() */
    b->code_size += width;
}

void
rb_iseq_builder_uint(struct rb_iseq_builder *b, uint64_t v)
{
    builder_number(b, v);
}

void
rb_iseq_builder_offset(struct rb_iseq_builder *b, int64_t bytes)
{
    builder_number(b, (uint64_t)bytes);
}

void
rb_iseq_builder_target(struct rb_iseq_builder *b, unsigned int insn_index)
{
    builder_fixup(b, FIXUP_TARGET, insn_index);
}

void
rb_iseq_builder_call_data(struct rb_iseq_builder *b, unsigned int index)
{
    builder_fixup(b, FIXUP_CALL_DATA, index);
}

void
rb_iseq_builder_is_entry(struct rb_iseq_builder *b, size_t offset)
{
    builder_fixup(b, FIXUP_IS_ENTRY, (unsigned int)offset);
}

static unsigned int
pool_add(struct literal_pool *pool, uintptr_t key, VALUE value)
{
    if (pool->index) {
        st_data_t slot;
        if (st_lookup(pool->index, (st_data_t)key, &slot)) return (unsigned int)slot;
    }
    else {
        for (unsigned int i = 0; i < pool->size; i++) {
            if (pool->keys[i] == key) return i;
        }
    }

    unsigned int slot = pool->size++;
    pool->keys[slot] = key;
    pool->values[slot] = value;

    if (pool->index) {
        st_insert(pool->index, (st_data_t)key, slot);
    }
    else if (pool->size > LINEAR_POOL_MAX) {
        pool->index = st_init_numtable_with_size(pool->size * 2);
        for (unsigned int i = 0; i < pool->size; i++) {
            st_insert(pool->index, (st_data_t)pool->keys[i], i);
        }
    }
    return slot;
}

void
rb_iseq_builder_literal(struct rb_iseq_builder *b, enum rb_iseq_literal_kind kind, uintptr_t key, VALUE value)
{
    builder_fixup(b, kind == ISEQ_LITERAL_OBJECT ? FIXUP_OBJECT :
                  b->types[b->operand_index] == TS_JITCELL ? FIXUP_CELL : FIXUP_RAW,
                  pool_add(&b->pools[kind], key, value));
}

/* Which special constants go inline.  This must not depend on anything which
 * can differ between the process dumping a binary and the one loading it,
 * as positions in the dump assume the same instruction lengths: static
 * symbols may be dynamic elsewhere, so they are literals. */
static bool
inline_value_p(VALUE v)
{
    const SIGNED_VALUE s = (SIGNED_VALUE)v;
    return SPECIAL_CONST_P(v) && !SYMBOL_P(v) && s >= INT16_MIN / 2 && s <= INT16_MAX / 2;
}

void
rb_iseq_builder_value(struct rb_iseq_builder *b, uintptr_t key, VALUE value)
{
    if (inline_value_p(value)) {
        builder_number(b, ((uint64_t)value << 1) | 1);
    }
    else {
        builder_fixup(b, FIXUP_OBJECT_VALUE, pool_add(&b->pools[ISEQ_LITERAL_OBJECT], key, value));
    }
}

#define ROUND8(n) (((size_t)(n) + 7) & ~(size_t)7)

/* Offsets of the parts of a code block. */
STATIC_ASSERT(iseq_call_data_size, sizeof(struct rb_call_data) == ISEQ_CALL_DATA_SIZE);

struct block_layout {
    size_t is_entries, call_data, pool[2], counts, code;
};

static struct block_layout
block_layout(const struct rb_iseq_constant_body *body, unsigned int raw_count, unsigned int object_count)
{
    struct block_layout l;
    /* The catch table slot goes first, where it is not between any operand and
     * what it refers to: whether there is one must not change the code, as a
     * loaded binary may lack a slot the compiler reserved. */
    size_t offset = body->has_catch_table ? sizeof(VALUE) : 0;
    l.is_entries = offset;
    offset = ROUND8(offset + ISEQ_IS_BYTESIZE(body));
    l.call_data = offset;
    offset = rb_iseq_literals_offset(body);
    l.pool[ISEQ_LITERAL_RAW] = offset;
    l.pool[ISEQ_LITERAL_OBJECT] = offset + raw_count * sizeof(VALUE);
    offset += rb_iseq_literals_bytes(raw_count, object_count);
    l.counts = offset - (raw_count || object_count ? sizeof(struct rb_iseq_literal_counts) : 0);
    offset += iseq_opt_table_size(body) * sizeof(VALUE);
    l.code = offset;
    return l;
}

/* Record the literal counts of a filled block and make the iseq use it. */
static void
block_publish(const rb_iseq_t *iseq, char *block, const struct block_layout *l,
              unsigned int raw_count, unsigned int object_count, rb_code_t *code)
{
    struct rb_iseq_constant_body *body = ISEQ_BODY(iseq);
    body->has_literals = raw_count || object_count;
    if (body->has_literals) {
        const struct rb_iseq_literal_counts counts = { raw_count, object_count };
        memcpy(block + l->counts, &counts, sizeof(counts));
    }

    body->memo_end = (VALUE *)(block + l->code);
    body->memo_block = block;
    /* The word before enter's JIT slot, the first raw literal, names the iseq:
     * it is how frames get from their code to it. */
    *(VALUE *)(block + l->pool[ISEQ_LITERAL_RAW] - sizeof(VALUE)) = (VALUE)iseq;
    RUBY_ASSERT(((uintptr_t)code & CFP_CODE_TAG) == 0);

    /* Publishing the code makes the literals visible to the GC. */
    body->iseq_encoded = code;
    rb_iseq_shape_sync(body);

    const VALUE *const objects = (const VALUE *)(block + l->pool[ISEQ_LITERAL_OBJECT]);
    for (unsigned int i = 0; i < object_count; i++) {
        if (!SPECIAL_CONST_P(objects[i])) {
            RB_OBJ_WRITTEN((VALUE)iseq, Qundef, objects[i]);
        }
    }
}

const VALUE *
rb_iseq_raw_literals(const struct rb_iseq_constant_body *body)
{
    return (const VALUE *)((const char *)rb_iseq_code_block(body) + rb_iseq_literals_offset(body));
}

void
rb_iseq_code_restore(const rb_iseq_t *iseq,
                     const VALUE *raw, unsigned int raw_count,
                     const VALUE *objects, unsigned int object_count,
                     const void *code, unsigned int code_size)
{
    const struct block_layout l = block_layout(ISEQ_BODY(iseq), raw_count, object_count);
    char *block = rb_segment_alloc(ISEQ_SEGMENT_MEMO, l.code);
    rb_code_t *insns = rb_segment_alloc(ISEQ_SEGMENT_CODE, code_size);
    memset(block, 0, l.code);
    memcpy(insns, code, code_size);
    if (raw_count) MEMCPY(block + l.pool[ISEQ_LITERAL_RAW], raw, VALUE, raw_count);
    if (object_count) MEMCPY(block + l.pool[ISEQ_LITERAL_OBJECT], objects, VALUE, object_count);
    block_publish(iseq, block, &l, raw_count, object_count, insns);
}

/* Bytes reserved for a fixup, and what escaping it adds. */
static inline unsigned int
fixup_width(const struct builder_fixup *fixup)
{
    return fixup->kind == FIXUP_TARGET ? ISEQ_WORD_WIDTH :
        fixup->kind == FIXUP_CELL ? ISEQ_SLOT_WIDTH : ISEQ_DISP_WIDTH;
}

static inline unsigned int
fixup_extra(const struct builder_fixup *fixup)
{
    return fixup->kind == FIXUP_TARGET ? ISEQ_ESCAPE_WIDTH : ISEQ_DISP_ESCAPE_WIDTH;
}

/* What goes in a memo operand: slots from the JIT slot, which is the first raw
 * literal.  A VALUE operand also says that it is not inline. */
static inline int64_t
fixup_disp(const struct rb_iseq_builder *b, const struct builder_fixup *fixup)
{
    size_t offset = 0;

    switch ((enum fixup_kind)fixup->kind) {
      case FIXUP_RAW:
        offset = b->pool_offset[ISEQ_LITERAL_RAW] + fixup->v * sizeof(VALUE);
        break;
      case FIXUP_OBJECT:
      case FIXUP_OBJECT_VALUE:
        offset = b->pool_offset[ISEQ_LITERAL_OBJECT] + fixup->v * sizeof(VALUE);
        break;
      case FIXUP_CALL_DATA:
        offset = b->call_data_offset + fixup->v * sizeof(struct rb_call_data);
        break;
      case FIXUP_IS_ENTRY:
        offset = b->is_entries_offset + fixup->v;
        break;
      case FIXUP_TARGET:
      case FIXUP_CELL:
        rb_bug("not a memo operand");
    }
    const int64_t disp = ((int64_t)offset - (int64_t)b->pool_offset[ISEQ_LITERAL_RAW]) / (int64_t)sizeof(VALUE);
    return fixup->kind == FIXUP_OBJECT_VALUE ? disp * 2 : disp;
}

/*
 * Make room for the escapes.  Those of memo operands are known; a jump too far
 * for a word gets one too, and widening it moves things further apart, so this
 * repeats until none is added, and then moves the code once.
 */
static void
widen_operands(struct rb_iseq_builder *b)
{
    unsigned int *const shift = b->shift; /* how far each instruction moves */
    unsigned int total;
    bool grew;

    do {
        unsigned int f = 0, moved = 0;
        for (unsigned int i = 0; i <= b->insn_count; i++) {
            shift[i] = moved;
            for (; f < b->fixup_count && b->fixups[f].insn == i; f++) {
                if (b->fixups[f].wide) moved += fixup_extra(&b->fixups[f]);
            }
        }
        total = moved;

        grew = false;
        for (f = 0; f < b->fixup_count; f++) {
            struct builder_fixup *fixup = &b->fixups[f];
            if (fixup->kind != FIXUP_TARGET || fixup->wide) continue;
            const int64_t distance = (int64_t)(b->insn_pos[fixup->v] + shift[fixup->v]) -
                (int64_t)(b->insn_pos[fixup->insn + 1] + shift[fixup->insn + 1]);
            if (needed_width((uint64_t)distance, TS_OFFSET) != ISEQ_WORD_WIDTH) {
                fixup->wide = 1;
                grew = true;
            }
        }
    } while (grew);

    if (!total) return;

    /* open the gaps from the end, then move what is noted about the code */
    unsigned int end = b->code_size, ahead = total;
    for (unsigned int f = b->fixup_count; f-- > 0;) {
        if (!b->fixups[f].wide) continue;
        const unsigned int tail = b->fixups[f].at + fixup_width(&b->fixups[f]);
        memmove(b->code + tail + ahead, b->code + tail, end - tail);
        end = tail;
        ahead -= fixup_extra(&b->fixups[f]);
    }
    unsigned int moved = 0;
    for (unsigned int f = 0; f < b->fixup_count; f++) {
        b->fixups[f].at += moved;
        if (b->fixups[f].wide) moved += fixup_extra(&b->fixups[f]);
    }
    for (unsigned int i = 0; i <= b->insn_count; i++) {
        b->insn_pos[i] += shift[i];
    }
    b->code_size += total;
}

unsigned int
rb_iseq_builder_layout(struct rb_iseq_builder *b, const struct rb_iseq_constant_body *body)
{
    const struct block_layout l = block_layout(body, b->pools[ISEQ_LITERAL_RAW].size,
                                               b->pools[ISEQ_LITERAL_OBJECT].size);
    b->is_entries_offset = l.is_entries;
    b->call_data_offset = l.call_data;
    b->pool_offset[0] = l.pool[0];
    b->pool_offset[1] = l.pool[1];
    b->prefix_size = l.code;

    bool escapes = false;
    for (unsigned int i = 0; i < b->fixup_count; i++) {
        struct builder_fixup *fixup = &b->fixups[i];
        if (fixup->kind == FIXUP_TARGET || fixup->kind == FIXUP_CELL) continue;
        const char type = fixup->kind == FIXUP_OBJECT_VALUE ? TS_VALUE : TS_ID;
        if (needed_width((uint64_t)fixup_disp(b, fixup), type) != ISEQ_DISP_WIDTH) {
            fixup->wide = 1;
            escapes = true;
        }
    }

    b->insn_pos[b->insn_count] = b->code_size;
    /* in a smaller method no jump can be too far */
    if (UNLIKELY(escapes || b->code_size >= INT16_MAX)) widen_operands(b);

    return b->code_size;
}

unsigned int
rb_iseq_builder_position(const struct rb_iseq_builder *b, unsigned int insn_index)
{
    RUBY_ASSERT(insn_index <= b->insn_count);
    return b->insn_pos[insn_index];
}

void
rb_iseq_builder_finish(struct rb_iseq_builder *b, const rb_iseq_t *iseq)
{
    const struct rb_iseq_constant_body *body = ISEQ_BODY(iseq);
    char *block = rb_segment_alloc(ISEQ_SEGMENT_MEMO, b->prefix_size);
    memset(block, 0, b->prefix_size);
    rb_code_t *code = rb_segment_alloc(ISEQ_SEGMENT_CODE, b->code_size);
    const uint64_t memo_index = (uint64_t)(block - rb_vm_memo_base) / sizeof(VALUE);

    for (unsigned int i = 0; i < b->fixup_count; i++) {
        const struct builder_fixup *fixup = &b->fixups[i];
        rb_code_t *const p = b->code + fixup->at;

        if (fixup->wide) write_opcode(b->code + b->insn_pos[fixup->insn], fixup->insn_id, 1);
        switch ((enum fixup_kind)fixup->kind) {
          case FIXUP_TARGET:
            write_operand(p, (uint64_t)((int64_t)b->insn_pos[fixup->v] - (int64_t)b->insn_pos[fixup->insn + 1]),
                          TS_OFFSET, fixup->wide);
            break;
          case FIXUP_CELL:
            /* the memo base: rb_iseq_jit_cell() and the other operands rely on it */
            RUBY_ASSERT(fixup->v == 0);
            write_operand(p, memo_index + b->pool_offset[ISEQ_LITERAL_RAW] / sizeof(VALUE), TS_JITCELL, false);
            break;
          case FIXUP_OBJECT_VALUE:
            write_operand(p, (uint64_t)fixup_disp(b, fixup), TS_VALUE, fixup->wide);
            break;
          default:
            write_operand(p, (uint64_t)fixup_disp(b, fixup), TS_ID, fixup->wide);
        }
    }
    memcpy(code, b->code, b->code_size);

    for (int i = 0; i < 2; i++) {
        if (b->pools[i].size) {
            MEMCPY(block + b->pool_offset[i], b->pools[i].values, VALUE, b->pools[i].size);
        }
    }

    const struct block_layout l = block_layout(body, b->pools[ISEQ_LITERAL_RAW].size,
                                               b->pools[ISEQ_LITERAL_OBJECT].size);
    block_publish(iseq, block, &l, b->pools[ISEQ_LITERAL_RAW].size, b->pools[ISEQ_LITERAL_OBJECT].size, code);
}
