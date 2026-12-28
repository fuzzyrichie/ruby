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

#include "insns.inc"
#include "insns_info.inc"

STATIC_ASSERT(iseq_insn_max, VM_INSTRUCTION_SIZE <= ISEQ_INSN_MAX);

#if OPT_DIRECT_THREADED_CODE
int rb_iseq_opcode_bias;
int16_t rb_iseq_insn_opcode[2][ISEQ_INSN_MAX];
uint16_t rb_iseq_opcode_insn[0x10000];
#endif

/* Must run before any iseq is compiled. */
void
rb_vm_encoded_insn_data_table_init(void)
{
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
    return (type == TS_NUM || type == TS_LINDEX) ? ISEQ_NUM_WIDTH : ISEQ_WORD_WIDTH;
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

    const rb_code_t *at = p;
    uint64_t v = rb_code_word(&p);
    if (types[n] == TS_VALUE || types[n] == TS_ISEQ) {
        if (v & 1) return NULL; /* inline special constant */
        v >>= 1;
    }
    return (const VALUE *)(at - v);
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
      case TS_CALLDATA:
        return (VALUE)rb_code_ref(&p);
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
        builder_operand(b, OPERAND_UINT, (uint16_t)(((uint64_t)value << 1) | 1));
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
    /* distance from the block offset to the operand */
#define DISTANCE(offset) ((uint64_t)(b->prefix_size - (offset)) + pos)
    switch ((enum operand_kind)op->kind) {
      case OPERAND_UINT:
        return op->v;
      case OPERAND_OFFSET:
        return op->v;
      case OPERAND_TARGET:
        return (uint64_t)((int64_t)b->insns[op->v].pos - (int64_t)next_pos);
      case OPERAND_RAW:
        return DISTANCE(b->pool_offset[ISEQ_LITERAL_RAW] + op->v * sizeof(VALUE));
      case OPERAND_OBJECT:
        return DISTANCE(b->pool_offset[ISEQ_LITERAL_OBJECT] + op->v * sizeof(VALUE));
      case OPERAND_OBJECT_VALUE:
        return DISTANCE(b->pool_offset[ISEQ_LITERAL_OBJECT] + op->v * sizeof(VALUE)) << 1;
      case OPERAND_CALL_DATA:
        return DISTANCE(b->call_data_offset + op->v * sizeof(struct rb_call_data));
      case OPERAND_IS_ENTRY:
        return DISTANCE(b->is_entries_offset + op->v);
    }
    UNREACHABLE_RETURN(0);
#undef DISTANCE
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
              unsigned int raw_count, unsigned int object_count)
{
    struct rb_iseq_constant_body *body = ISEQ_BODY(iseq);
    body->has_literals = raw_count || object_count;
    if (body->has_literals) {
        const struct rb_iseq_literal_counts counts = { raw_count, object_count };
        memcpy(block + l->counts, &counts, sizeof(counts));
    }

    /* Publishing the code makes the literals visible to the GC. */
    body->iseq_encoded = (rb_code_t *)block + l->code;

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
    char *block = rb_iseq_heap_alloc(l.code + code_size);
    memset(block, 0, l.code);
    memcpy(block + l.code, code, code_size);
    if (raw_count) MEMCPY(block + l.pool[ISEQ_LITERAL_RAW], raw, VALUE, raw_count);
    if (object_count) MEMCPY(block + l.pool[ISEQ_LITERAL_OBJECT], objects, VALUE, object_count);
    block_publish(iseq, block, &l, raw_count, object_count);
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
    if (width != base_width) {
        memset(p, 0xff, base_width);
        memcpy(p + base_width, &v, sizeof(v));
    }
    else if (base_width == ISEQ_NUM_WIDTH) {
        p[0] = (rb_code_t)v;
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
    char *block = rb_iseq_heap_alloc(b->prefix_size + b->code_size);
    memset(block, 0, b->prefix_size);
    rb_code_t *code = (rb_code_t *)block + b->prefix_size;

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
    block_publish(iseq, block, &l, b->pools[ISEQ_LITERAL_RAW].size, b->pools[ISEQ_LITERAL_OBJECT].size);
}
