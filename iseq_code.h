#ifndef RUBY_ISEQ_CODE_H
#define RUBY_ISEQ_CODE_H 1
/**********************************************************************

  iseq_code.h - the variable length instruction encoding

  An instruction is a two byte opcode followed by its operands.  With direct
  threaded code the opcode is where the instruction's handler is, as a signed
  offset from a base chosen at boot, so that dispatching needs no table.
  Otherwise it is the instruction's number.

  The width of
  an operand is fixed by its type, so that the interpreter does not have to
  discover it:

      rb_num_t, lindex_t    1 byte
      everything else       2 bytes, native endian

  A value which does not fit is replaced by all ones, followed by the value in
  8 bytes.  Such escapes are rare.  With direct threaded code, an instruction
  which has one gets a second "wide" opcode, whose handler checks each operand;
  the plain handler does not check.  Both opcodes are the same instruction to
  everything else.

  What the integer means depends on the operand type:

      rb_num_t, lindex_t   the value
      OFFSET               signed, in bytes from the next instruction
      VALUE, ISEQ          bit 0 set: the rest is the signed VALUE of a
                           special constant; clear: the rest locates a
                           literal slot
      ID, CDHASH, builtin, locates a literal slot
      funcptr
      inline caches,       locates the cache
      CALL_DATA

  Locations are PC relative, like x86-64's RIP relative addressing: they give
  the number of bytes from the target to the operand itself.  The literals and
  caches precede the code in the same block, so the distance is positive and
  the code needs no relocation.

  The block of an iseq, from low to high addresses:

      catch table pointer  only when body->has_catch_table
      inline caches        ISEQ_IS_ENTRIES()
      call data            ISEQ_CALL_DATA()
      raw literals         IDs and C pointers
      object literals      marked by the GC
      struct rb_iseq_literal_counts, if there are literals
      opt_table            (opt_num + 1) VALUEs
      code                 body->iseq_encoded

**********************************************************************/
#include "vm_core.h"
#include "vm_callinfo.h"
#include "iseq.h"
#include "iseq_heap.h"

/* decoding */

/* For reading unaligned values from the code.  memcpy is a macro for a wrapper
 * function here, which GCC does not always inline into vm_exec_core. */
#ifdef __GNUC__
# define ISEQ_LOAD(to, from) __builtin_memcpy(&(to), (from), sizeof(to))
#else
# define ISEQ_LOAD(to, from) memcpy(&(to), (from), sizeof(to))
#endif

#if OPT_CALL_THREADED_CODE
# error variable length instructions do not support call threaded code
#endif

#if OPT_DIRECT_THREADED_CODE
/* The offsets vm_exec_core's handlers have from its dispatch base label. */
const int *const *rb_vm_insn_offset_tables(void); /* plain, then wide */
extern int rb_iseq_opcode_bias;           /* from that label to what opcodes count from */
#define ISEQ_INSN_MAX 512
extern int16_t rb_iseq_insn_opcode[2][ISEQ_INSN_MAX]; /* [wide][instruction] to opcode */
extern uint16_t rb_iseq_opcode_insn[0x10000]; /* opcode to instruction */
#endif

/* The opcode at pc, as it is in the code. */
static inline int
rb_iseq_opcode(const rb_code_t *pc)
{
    int16_t opcode;
    ISEQ_LOAD(opcode, pc);
    return opcode;
}

/* The instruction at pc, which may be a trace instruction. */
static inline int
rb_iseq_insn_at(const rb_code_t *pc)
{
#if OPT_DIRECT_THREADED_CODE
    return rb_iseq_opcode_insn[(uint16_t)rb_iseq_opcode(pc)];
#else
    return rb_iseq_opcode(pc);
#endif
}

/* Write the opcode of an instruction whose operands are already at pc, as it
 * depends on whether any of them is escaped. */
void rb_iseq_insn_write(rb_code_t *pc, int insn);

/* Three process wide segments.  Each grows as a chain of blocks, which never
 * move, and every block starts with a header giving its size:
 *
 *   code   the instructions of every iseq, end to end, and nothing else
 *   memo   literals, call data and inline caches, addressed by slot index
 *   debug  line info, which RUBY_STRIP_DEBUG=1 leaves out
 */
enum rb_segment_kind {
    ISEQ_SEGMENT_CODE,
    ISEQ_SEGMENT_MEMO,
    ISEQ_SEGMENT_DEBUG,
    ISEQ_SEGMENT_COUNT
};
struct rb_segment_header {
    uint32_t magic;
    uint32_t kind;                   /* enum rb_segment_kind */
    size_t size;                     /* of the whole block, this header included */
    size_t used;                     /* bytes handed out so far, header included */
    struct rb_segment_header *next;  /* the block before this one */
};
/* Memo operands count 8 byte slots from here.  All memo blocks are mapped within
 * reach of them. */
extern char *rb_vm_memo_base;
extern bool rb_vm_strip_debug;
void *rb_segment_alloc(enum rb_segment_kind kind, size_t size);
void rb_segment_free(enum rb_segment_kind kind, void *ptr, size_t size);
bool rb_segment_has_p(enum rb_segment_kind kind, const void *ptr);
/* Add delta memo slots to every memo operand of the instruction. */
void rb_iseq_code_relocate(rb_code_t *pc, int insn, int64_t delta);
/* The memo slot binaries count the iseq's operands from. */
int64_t rb_iseq_memo_index(const struct rb_iseq_constant_body *body);

/* Widths of the operand classes, and what an escape adds. */
#define ISEQ_NUM_WIDTH 1u
#define ISEQ_WORD_WIDTH 2u
#define ISEQ_SLOT_WIDTH 4u /* enter's JIT slot, an absolute memo slot number */
/* Every other memo operand counts slots from enter's JIT slot, in one signed
 * byte: the memo base.  -128 is the escape, which four bytes follow. */
#define ISEQ_DISP_WIDTH 1u
#define ISEQ_DISP_ESCAPE 0x80
#define ISEQ_DISP_ESCAPE_WIDTH 4u
#define ISEQ_ESCAPE_WIDTH 8u

/* Keeps the test for an escape a branch.  As a conditional select, the next PC
 * would wait for the operand to be loaded; as a branch which is practically
 * never taken, the CPU runs ahead. */
#ifdef __GNUC__
# define ISEQ_KEEP_BRANCH() __asm__ __volatile__("")
#else
# define ISEQ_KEEP_BRANCH() ((void)0)
#endif

/* A variable length integer, as used by the insns info stream:
 *
 *     0xxxxxxx                      1 byte,   7 bit value
 *     10xxxxxx  + 1 byte            2 bytes, 14 bit value
 *     110xxxxx  + 3 bytes           4 bytes, 29 bit value
 *     111xxxxx  + 8 bytes           9 bytes, 64 bit value
 */
static ALWAYS_INLINE(uint64_t rb_code_uint(const rb_code_t **ptr));
static inline uint64_t
rb_code_uint(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    uint64_t v = p[0];

    if (LIKELY(v < 0x80)) {
        *ptr = p + 1;
    }
    else if (v < 0xc0) {
        v = ((v & 0x3f) << 8) | p[1];
        *ptr = p + 2;
    }
    else if (v < 0xe0) {
        v = ((v & 0x1f) << 24) | ((uint64_t)p[1] << 16) | ((uint64_t)p[2] << 8) | p[3];
        *ptr = p + 4;
    }
    else {
        ISEQ_LOAD(v, p + 1);
        *ptr = p + 9;
    }
    return v;
}

/* A one byte operand. */
static ALWAYS_INLINE(uint64_t rb_code_num(const rb_code_t **ptr));
static inline uint64_t
rb_code_num(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    uint64_t v = p[0];

    if (LIKELY(v != UINT8_MAX)) {
        *ptr = p + ISEQ_NUM_WIDTH;
    }
    else {
        ISEQ_KEEP_BRANCH();
        ISEQ_LOAD(v, p + ISEQ_NUM_WIDTH);
        *ptr = p + ISEQ_NUM_WIDTH + ISEQ_ESCAPE_WIDTH;
    }
    return v;
}

/* A two byte operand. */
static ALWAYS_INLINE(uint64_t rb_code_word(const rb_code_t **ptr));
static inline uint64_t
rb_code_word(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    uint16_t w;
    ISEQ_LOAD(w, p);
    uint64_t v = w;

    if (LIKELY(v != UINT16_MAX)) {
        *ptr = p + ISEQ_WORD_WIDTH;
    }
    else {
        ISEQ_KEEP_BRANCH();
        ISEQ_LOAD(v, p + ISEQ_WORD_WIDTH);
        *ptr = p + ISEQ_WORD_WIDTH + ISEQ_ESCAPE_WIDTH;
    }
    return v;
}

/* The same readers for the plain handlers, which only run on instructions
 * without escapes. */
#if OPT_DIRECT_THREADED_CODE
static ALWAYS_INLINE(uint64_t rb_code_num_narrow(const rb_code_t **ptr));
static inline uint64_t
rb_code_num_narrow(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    VM_ASSERT(p[0] != UINT8_MAX);
    *ptr = p + ISEQ_NUM_WIDTH;
    return p[0];
}

static ALWAYS_INLINE(uint64_t rb_code_word_narrow(const rb_code_t **ptr));
static inline uint64_t
rb_code_word_narrow(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    uint16_t w;
    ISEQ_LOAD(w, p);
    VM_ASSERT(w != UINT16_MAX);
    *ptr = p + ISEQ_WORD_WIDTH;
    return w;
}
#else
# define rb_code_num_narrow(ptr) rb_code_num(ptr)
# define rb_code_word_narrow(ptr) rb_code_word(ptr)
#endif

/* A signed two byte operand, so that decoding it is a sign extension.  All
 * ones is the escape, which makes -1 one of the values needing it. */
/* enter's CALL_SHAPE: fixed width, filled in when the code is published */
static ALWAYS_INLINE(const rb_code_t *rb_code_shape(const rb_code_t **ptr));
static inline const rb_code_t *
rb_code_shape(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    *ptr = p + ISEQ_SHAPE_WIDTH;
    return p;
}

static ALWAYS_INLINE(int64_t rb_code_sint(const rb_code_t **ptr));
static inline int64_t
rb_code_sint(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    uint16_t w;
    ISEQ_LOAD(w, p);

    if (LIKELY(w != UINT16_MAX)) {
        *ptr = p + ISEQ_WORD_WIDTH;
        return (int16_t)w;
    }
    else {
        ISEQ_KEEP_BRANCH();
        int64_t v;
        ISEQ_LOAD(v, p + ISEQ_WORD_WIDTH);
        *ptr = p + ISEQ_WORD_WIDTH + ISEQ_ESCAPE_WIDTH;
        return v;
    }
}

static ALWAYS_INLINE(uint32_t rb_code_slot(const rb_code_t **ptr));
static inline uint32_t
rb_code_slot(const rb_code_t **ptr)
{
    uint32_t v;
    ISEQ_LOAD(v, *ptr);
    *ptr += ISEQ_SLOT_WIDTH;
    return v;
}

static ALWAYS_INLINE(void *rb_code_cell(const rb_code_t **ptr));
static inline void *
rb_code_cell(const rb_code_t **ptr)
{
    return rb_vm_memo_base + (size_t)rb_code_slot(ptr) * sizeof(VALUE);
}

static ALWAYS_INLINE(int64_t rb_code_disp(const rb_code_t **ptr));
static inline int64_t
rb_code_disp(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;

    if (LIKELY(p[0] != ISEQ_DISP_ESCAPE)) {
        *ptr = p + ISEQ_DISP_WIDTH;
        return (int8_t)p[0];
    }
    else {
        ISEQ_KEEP_BRANCH();
        int32_t v;
        ISEQ_LOAD(v, p + ISEQ_DISP_WIDTH);
        *ptr = p + ISEQ_DISP_WIDTH + ISEQ_DISP_ESCAPE_WIDTH;
        return v;
    }
}

static ALWAYS_INLINE(int64_t rb_code_disp_narrow(const rb_code_t **ptr));
static inline int64_t
rb_code_disp_narrow(const rb_code_t **ptr)
{
    const rb_code_t *p = *ptr;
    VM_ASSERT(p[0] != ISEQ_DISP_ESCAPE);
    *ptr = p + ISEQ_DISP_WIDTH;
    return (int8_t)p[0];
}

static inline void *
rb_code_memo_ref(const char *memo, int64_t disp)
{
    return (void *)(memo + disp * (int64_t)sizeof(VALUE));
}

static inline VALUE
rb_code_memo_value(const char *memo, int64_t v)
{
    if (v & 1) return (VALUE)(SIGNED_VALUE)(v >> 1);
    return *(const VALUE *)rb_code_memo_ref(memo, v >> 1);
}

#define rb_code_ref(ptr, memo) rb_code_memo_ref(memo, rb_code_disp(ptr))
#define rb_code_ref_narrow(ptr, memo) rb_code_memo_ref(memo, rb_code_disp_narrow(ptr))
#define rb_code_literal(ptr, memo) (*(const VALUE *)rb_code_ref(ptr, memo))
#define rb_code_literal_narrow(ptr, memo) (*(const VALUE *)rb_code_ref_narrow(ptr, memo))
#define rb_code_value(ptr, memo) rb_code_memo_value(memo, rb_code_disp(ptr))
#define rb_code_value_narrow(ptr, memo) rb_code_memo_value(memo, rb_code_disp_narrow(ptr))
#define rb_code_cell_narrow(ptr) rb_code_cell(ptr)

static ALWAYS_INLINE(int64_t rb_code_sint_narrow(const rb_code_t **ptr));
static inline int64_t
rb_code_sint_narrow(const rb_code_t **ptr)
{
    return (int16_t)rb_code_word_narrow(ptr);
}

#define rb_code_shape_narrow(ptr) rb_code_shape(ptr)

/* Length in bytes of the instruction at pc. */
unsigned int rb_iseq_insn_bytesize(const rb_code_t *pc);
/* The same when the opcode at pc is not there, and insn is what it is. */
unsigned int rb_iseq_insn_bytesize_as(const rb_code_t *pc, int insn);
/* The literal slot operand n refers to, NULL for an inline special constant.
 * n must be a VALUE, ISEQ, CDHASH, ID, builtin or funcptr operand. */
const VALUE *rb_iseq_literal_slot(const char *memo, const rb_code_t *pc, int n);
/* The first raw literal slot; they end where the object literals begin. */
const VALUE *rb_iseq_raw_literals(const struct rb_iseq_constant_body *body);
/* Allocate a code block around already encoded code, setting body->iseq_encoded.
 * The opcodes are the caller's to write. */
void rb_iseq_code_restore(const rb_iseq_t *iseq,
                          const VALUE *raw, unsigned int raw_count,
                          const VALUE *objects, unsigned int object_count,
                          const void *code, unsigned int code_size);
/* Operand n of the instruction at pc, as the value the instruction sees. */
VALUE rb_iseq_operand(const char *memo, const rb_code_t *pc, int n);

/* The bare instruction at pc, whether or not it is traced. */
static inline int
rb_iseq_bare_insn(const rb_code_t *pc)
{
    return rb_vm_insn_decode(rb_iseq_insn_at(pc));
}

/* Where ISEQ_IS_ENTRY() is, relative to ISEQ_IS_ENTRIES(), before that is allocated. */
static inline size_t
rb_iseq_is_entry_offset(const struct rb_iseq_constant_body *body, char op_type, unsigned int index)
{
    const size_t ivc_bytes = iseq_body_ivc_size(body) * sizeof(struct iseq_inline_iv_cache_entry);

    switch (op_type) {
      case 'A': /* TS_IVC */
        return index * sizeof(struct iseq_inline_iv_cache_entry);
      case 'K': /* TS_IC */
        return ivc_bytes + index * sizeof(struct iseq_inline_constant_cache);
      default: /* TS_ICVARC */
        return ivc_bytes + iseq_body_ic_size(body) * sizeof(struct iseq_inline_constant_cache) +
            index * sizeof(struct iseq_inline_cvar_cache_entry);
    }
}

/* encoding */

enum rb_iseq_literal_kind {
    ISEQ_LITERAL_RAW,     /* not marked */
    ISEQ_LITERAL_OBJECT,
};

struct rb_iseq_builder;

/* max_insns and max_operands bound what will be added. */
/* The builder lives in memory of the given size which the GC scans. */
size_t rb_iseq_builder_memsize(unsigned int max_insns, unsigned int max_operands);
struct rb_iseq_builder *rb_iseq_builder_init(void *memory, unsigned int max_insns, unsigned int max_operands);
void rb_iseq_builder_insn(struct rb_iseq_builder *b, int insn);
/* Operands of the last added instruction, in order. */
void rb_iseq_builder_shape(struct rb_iseq_builder *b);
void rb_iseq_builder_uint(struct rb_iseq_builder *b, uint64_t v);
void rb_iseq_builder_offset(struct rb_iseq_builder *b, int64_t bytes);
/* a jump to the instruction with this index, resolved by layout */
void rb_iseq_builder_target(struct rb_iseq_builder *b, unsigned int insn_index);
/* Equal keys share a literal slot. */
void rb_iseq_builder_literal(struct rb_iseq_builder *b, enum rb_iseq_literal_kind kind, uintptr_t key, VALUE value);
/* A VALUE operand, inlined when it can be, otherwise a literal. */
void rb_iseq_builder_value(struct rb_iseq_builder *b, uintptr_t key, VALUE value);
void rb_iseq_builder_call_data(struct rb_iseq_builder *b, unsigned int index);
/* An entry of ISEQ_IS_ENTRIES(), by its byte offset in there. */
void rb_iseq_builder_is_entry(struct rb_iseq_builder *b, size_t offset);

/* Choose operand widths.  Returns the code size in bytes. */
unsigned int rb_iseq_builder_layout(struct rb_iseq_builder *b, const struct rb_iseq_constant_body *body);
/* Byte position of the instruction with this index; index == count gives the code size. */
unsigned int rb_iseq_builder_position(const struct rb_iseq_builder *b, unsigned int insn_index);
/* Allocate the block and write it, setting body->iseq_encoded.
 * The inline caches and call data are left zeroed. */
void rb_iseq_builder_finish(struct rb_iseq_builder *b, const rb_iseq_t *iseq);
void rb_iseq_builder_free(struct rb_iseq_builder *b, VALUE *tmpbuf);

#endif /* RUBY_ISEQ_CODE_H */
