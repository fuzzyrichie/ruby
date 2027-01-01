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
      default:
        return ISEQ_SLOT_WIDTH;
    }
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
        const unsigned int width = operand_width(types[i]);
        const unsigned int len = rb_code_operand_len(p, width);
        if (len != width) wide = 1;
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
        p += rb_code_operand_len(p, operand_width(types[i]));
    }
    return (unsigned int)(p - pc);
}

unsigned int
rb_iseq_insn_bytesize(const rb_code_t *pc)
{
    return rb_iseq_insn_bytesize_as(pc, rb_iseq_bare_insn(pc));
}

const VALUE *
rb_iseq_literal_slot(const rb_code_t *pc, int n)
{
    const char *types = insn_op_types(rb_iseq_bare_insn(pc));
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; i < n; i++) {
        p += rb_code_operand_len(p, operand_width(types[i]));
    }

    uint32_t v = rb_code_slot(&p);
    if (types[n] == TS_VALUE || types[n] == TS_ISEQ) {
        if (v & 1) return NULL; /* inline special constant */
        v >>= 1;
    }
    return (const VALUE *)rb_vm_memo_base + v;
}

void
rb_iseq_code_relocate(rb_code_t *pc, int insn, int64_t delta)
{
    const char *types = insn_op_types(insn);
    rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; types[i]; i++) {
        const unsigned int width = operand_width(types[i]);
        if (width == ISEQ_SLOT_WIDTH) {
            uint32_t v;
            memcpy(&v, p, sizeof(v));
            if (types[i] == TS_VALUE || types[i] == TS_ISEQ) {
                if (!(v & 1)) v += (uint32_t)(delta * 2);
            }
            else {
                v += (uint32_t)delta;
            }
            memcpy(p, &v, sizeof(v));
        }
        p += rb_code_operand_len(p, width);
    }
}

VALUE
rb_iseq_operand(const rb_code_t *pc, int n)
{
    const char *types = insn_op_types(rb_iseq_bare_insn(pc));
    const rb_code_t *p = pc + ISEQ_OPCODE_WIDTH;

    for (int i = 0; i < n; i++) {
        p += rb_code_operand_len(p, operand_width(types[i]));
    }

    switch (types[n]) {
      case TS_OFFSET:
        return (VALUE)rb_code_sint(&p);
      case TS_VALUE:
      case TS_ISEQ:
        return rb_code_value(&p);
      case TS_CDHASH:
      case TS_ID:
      case TS_BUILTIN:
      case TS_FUNCPTR:
        return rb_code_literal(&p);
      case TS_IC:
      case TS_IVC:
      case TS_ICVARC:
      case TS_JITCELL:
      case TS_CALLDATA:
        return (VALUE)rb_code_ref(&p);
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

enum operand_kind {
    OPERAND_UINT,       /* v is encoded as is */
    OPERAND_SHAPE,      /* zeros, for rb_iseq_shape_sync() */
    OPERAND_OFFSET,     /* v is a byte offset */
    OPERAND_TARGET,     /* v is an instruction index */
    OPERAND_RAW,        /* v is a raw literal slot */
    OPERAND_OBJECT,     /* v is an object literal slot */
    OPERAND_OBJECT_VALUE, /* the same, for a VALUE operand */
    OPERAND_CALL_DATA,  /* v is an index */
    OPERAND_IS_ENTRY,   /* v is a byte offset in is_entries */
};

struct builder_insn {
    unsigned int first_operand;
    unsigned int pos;
    uint16_t insn;
};

struct builder_operand {
    uint64_t v;
    uint8_t kind;
    uint8_t width;
    uint8_t base_width; /* what the operand type calls for */
};

struct literal_pool {
    VALUE *values;
    uintptr_t *keys;
    unsigned int size;
    st_table *index; /* only once the pool is big */
};

struct rb_iseq_builder {
    struct builder_insn *insns;
    struct builder_operand *operands;
    struct literal_pool pools[2];
    unsigned int insn_count, operand_count;
    unsigned int max_insns, max_operands;
    unsigned int code_size; /* so far, without any escapes added by layout */
    bool wide_operand; /* a number or offset which needs an escape */

    /* offsets in the block, set by layout */
    size_t is_entries_offset, call_data_offset, pool_offset[2], prefix_size;
    uint64_t memo_index; /* of the run, known by finish */
};

#define LINEAR_POOL_MAX 16

/* The builder and its arrays live in one temporary buffer, on the stack when
 * small, which the GC scans
 * conservatively: that pins the literals until they are written out. */
size_t
rb_iseq_builder_memsize(unsigned int max_insns, unsigned int max_operands)
{
    return sizeof(struct rb_iseq_builder) +
        ((size_t)max_insns + 1) * sizeof(struct builder_insn) +
        (size_t)max_operands * sizeof(struct builder_operand) +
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
    CARVE(b->insns, struct builder_insn, max_insns + 1);
    CARVE(b->operands, struct builder_operand, max_operands);
    for (int i = 0; i < 2; i++) {
        CARVE(b->pools[i].values, VALUE, max_operands);
        CARVE(b->pools[i].keys, uintptr_t, max_operands);
    }
#undef CARVE
    b->insns[0] = (struct builder_insn){0};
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

void
rb_iseq_builder_insn(struct rb_iseq_builder *b, int insn)
{
    RUBY_ASSERT(b->insn_count < b->max_insns);
    b->insns[b->insn_count++] = (struct builder_insn){
        .first_operand = b->operand_count,
        .pos = b->code_size,
        .insn = (uint16_t)insn,
    };
    b->code_size += ISEQ_OPCODE_WIDTH;
    b->insns[b->insn_count].first_operand = b->operand_count;
}

/* The width needed by an operand of the given base width to hold v. */
static inline unsigned int
needed_width(uint64_t v, unsigned int base_width, enum operand_kind kind)
{
    if (kind == OPERAND_OFFSET || kind == OPERAND_TARGET) {
        const int64_t s = (int64_t)v;
        return s >= INT16_MIN && s <= INT16_MAX && s != -1 ? base_width : base_width + ISEQ_ESCAPE_WIDTH;
    }
    if (base_width == ISEQ_SLOT_WIDTH) return base_width;
    const uint64_t escape = base_width == ISEQ_NUM_WIDTH ? UINT8_MAX : UINT16_MAX;
    return v < escape ? base_width : base_width + ISEQ_ESCAPE_WIDTH;
}

ALWAYS_INLINE(static void builder_operand(struct rb_iseq_builder *b, enum operand_kind kind, uint64_t v));
static void
builder_operand(struct rb_iseq_builder *b, enum operand_kind kind, uint64_t v)
{
    RUBY_ASSERT(b->operand_count < b->max_operands);
    const struct builder_insn *insn = &b->insns[b->insn_count - 1];
    const uint8_t width = (uint8_t)operand_width(insn_op_types(insn->insn)[b->operand_count - insn->first_operand]);
    if (needed_width(v, width, kind) != width &&
        (kind == OPERAND_UINT || kind == OPERAND_OFFSET)) {
        b->wide_operand = true;
    }
    b->operands[b->operand_count++] = (struct builder_operand){ .v = v, .kind = kind, .width = width, .base_width = width };
    b->insns[b->insn_count].first_operand = b->operand_count;
    b->code_size += width;
}

void
rb_iseq_builder_shape(struct rb_iseq_builder *b)
{
    builder_operand(b, OPERAND_SHAPE, 0);
}

void
rb_iseq_builder_uint(struct rb_iseq_builder *b, uint64_t v)
{
    builder_operand(b, OPERAND_UINT, v);
}

void
rb_iseq_builder_offset(struct rb_iseq_builder *b, int64_t bytes)
{
    builder_operand(b, OPERAND_OFFSET, (uint64_t)bytes);
}

void
rb_iseq_builder_target(struct rb_iseq_builder *b, unsigned int insn_index)
{
    builder_operand(b, OPERAND_TARGET, insn_index);
}

void
rb_iseq_builder_call_data(struct rb_iseq_builder *b, unsigned int index)
{
    builder_operand(b, OPERAND_CALL_DATA, index);
}

void
rb_iseq_builder_is_entry(struct rb_iseq_builder *b, size_t offset)
{
    builder_operand(b, OPERAND_IS_ENTRY, offset);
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

static void
builder_literal(struct rb_iseq_builder *b, enum rb_iseq_literal_kind kind, uintptr_t key, VALUE value,
                enum operand_kind operand_kind)
{
    builder_operand(b, operand_kind, pool_add(&b->pools[kind], key, value));
}

void
rb_iseq_builder_literal(struct rb_iseq_builder *b, enum rb_iseq_literal_kind kind, uintptr_t key, VALUE value)
{
    builder_literal(b, kind, key, value, kind == ISEQ_LITERAL_OBJECT ? OPERAND_OBJECT : OPERAND_RAW);
}

/* Which special constants go inline.  This must not depend on anything which
 * can differ between the process dumping a binary and the one loading it,
 * as positions in the dump assume the same instruction lengths: static
 * symbols may be dynamic elsewhere, so they are literals. */
static bool
inline_value_p(VALUE v)
{
    const SIGNED_VALUE s = (SIGNED_VALUE)v;
    /* -1 would encode as the escape */
    return SPECIAL_CONST_P(v) && !SYMBOL_P(v) && s >= INT16_MIN / 2 && s <= INT16_MAX / 2 && s != -1;
}

void
rb_iseq_builder_value(struct rb_iseq_builder *b, uintptr_t key, VALUE value)
{
    if (inline_value_p(value)) {
        builder_operand(b, OPERAND_UINT, (uint32_t)(((uint64_t)value << 1) | 1));
    }
    else {
        builder_literal(b, ISEQ_LITERAL_OBJECT, key, value, OPERAND_OBJECT_VALUE);
    }
}

/* The integer to encode for an operand which starts at pos. */
static uint64_t
operand_encoding(const struct rb_iseq_builder *b, const struct builder_insn *insn, unsigned int next_pos,
                 const struct builder_operand *op, unsigned int pos)
{
    /* the memo slot at this offset of the run */
#define SLOT(offset) (b->memo_index + (offset) / sizeof(VALUE))
    switch ((enum operand_kind)op->kind) {
      case OPERAND_UINT:
      case OPERAND_SHAPE:
        return op->v;
      case OPERAND_OFFSET:
        return op->v;
      case OPERAND_TARGET:
        return (uint64_t)((int64_t)b->insns[op->v].pos - (int64_t)next_pos);
      case OPERAND_RAW:
        return SLOT(b->pool_offset[ISEQ_LITERAL_RAW] + op->v * sizeof(VALUE));
      case OPERAND_OBJECT:
        return SLOT(b->pool_offset[ISEQ_LITERAL_OBJECT] + op->v * sizeof(VALUE));
      case OPERAND_OBJECT_VALUE:
        return SLOT(b->pool_offset[ISEQ_LITERAL_OBJECT] + op->v * sizeof(VALUE)) << 1;
      case OPERAND_CALL_DATA:
        return SLOT(b->call_data_offset + op->v * sizeof(struct rb_call_data));
      case OPERAND_IS_ENTRY:
        return SLOT(b->is_entries_offset + op->v);
    }
    UNREACHABLE_RETURN(0);
#undef SLOT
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

    /* Operands start out at their base width and only ever escape.  Growing an
     * instruction only moves things further apart, so this converges. */
    /* Positions are as the builder added them up.  In a small block with no
     * wide operand no distance or jump can be too far, so they are final. */
    b->insns[b->insn_count].pos = b->code_size;
    if (!b->wide_operand && b->prefix_size + b->code_size < INT16_MAX) return b->code_size;

    bool grew;
    do {
        unsigned int pos = 0;
        for (unsigned int i = 0; i < b->insn_count; i++) {
            struct builder_insn *insn = &b->insns[i];
            insn->pos = pos;
            pos += ISEQ_OPCODE_WIDTH;
            for (unsigned int j = insn->first_operand; j < insn[1].first_operand; j++) {
                pos += b->operands[j].width;
            }
        }
        b->insns[b->insn_count].pos = pos;
        b->code_size = pos;

        grew = false;
        for (unsigned int i = 0; i < b->insn_count; i++) {
            const struct builder_insn *insn = &b->insns[i];
            unsigned int at = insn->pos + ISEQ_OPCODE_WIDTH;
            for (unsigned int j = insn->first_operand; j < insn[1].first_operand; j++) {
                struct builder_operand *op = &b->operands[j];
                unsigned int need = needed_width(operand_encoding(b, insn, insn[1].pos, op, at), op->base_width,
                                                 (enum operand_kind)op->kind);
                at += op->width;
                if (need > op->width) {
                    op->width = (uint8_t)need;
                    grew = true;
                }
            }
        }
    } while (grew);

    return b->code_size;
}

unsigned int
rb_iseq_builder_position(const struct rb_iseq_builder *b, unsigned int insn_index)
{
    RUBY_ASSERT(insn_index <= b->insn_count);
    return b->insns[insn_index].pos;
}

/* Write v in exactly width bytes: the base width, or that plus an escape. */
static rb_code_t *
write_operand(rb_code_t *p, uint64_t v, unsigned int base_width, unsigned int width)
{
    if (base_width == ISEQ_SHAPE_WIDTH) {
        memset(p, 0, width);
    }
    else if (width != base_width) {
        memset(p, 0xff, base_width);
        memcpy(p + base_width, &v, sizeof(v));
    }
    else if (base_width == ISEQ_NUM_WIDTH) {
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
    return p + width;
}

void
rb_iseq_builder_finish(struct rb_iseq_builder *b, const rb_iseq_t *iseq)
{
    const struct rb_iseq_constant_body *body = ISEQ_BODY(iseq);
    char *block = rb_segment_alloc(ISEQ_SEGMENT_MEMO, b->prefix_size);
    memset(block, 0, b->prefix_size);
    rb_code_t *code = rb_segment_alloc(ISEQ_SEGMENT_CODE, b->code_size);
    b->memo_index = (uint64_t)(block - rb_vm_memo_base) / sizeof(VALUE);

    for (unsigned int i = 0; i < b->insn_count; i++) {
        const struct builder_insn *insn = &b->insns[i];
        rb_code_t *p = code + insn->pos;
        p += ISEQ_OPCODE_WIDTH;
        int wide = 0;
        for (unsigned int j = insn->first_operand; j < insn[1].first_operand; j++) {
            const struct builder_operand *op = &b->operands[j];
            /* the usual operand: a small number, encoded as it is */
            if (LIKELY(op->kind == OPERAND_UINT && op->width == ISEQ_NUM_WIDTH && op->base_width == ISEQ_NUM_WIDTH)) {
                *p++ = (rb_code_t)op->v;
                continue;
            }
            wide |= op->width != op->base_width;
            uint64_t v = operand_encoding(b, insn, insn[1].pos, op, (unsigned int)(p - code));
            p = write_operand(p, v, op->base_width, op->width);
        }
        RUBY_ASSERT(p == code + insn[1].pos);
        write_opcode(code + insn->pos, insn->insn, wide);
    }

    for (int i = 0; i < 2; i++) {
        if (b->pools[i].size) {
            MEMCPY(block + b->pool_offset[i], b->pools[i].values, VALUE, b->pools[i].size);
        }
    }

    const struct block_layout l = block_layout(body, b->pools[ISEQ_LITERAL_RAW].size,
                                               b->pools[ISEQ_LITERAL_OBJECT].size);
    block_publish(iseq, block, &l, b->pools[ISEQ_LITERAL_RAW].size, b->pools[ISEQ_LITERAL_OBJECT].size, code);
}
