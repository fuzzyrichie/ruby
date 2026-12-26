#ifndef RUBY_ISEQ_HEAP_H
#define RUBY_ISEQ_HEAP_H 1
/**********************************************************************

  iseq_heap.h - a heap dedicated to the data owned by instruction sequences

  Everything an iseq owns (its code, literals, inline caches and tables) is
  written once and then lives exactly as long as the iseq does.  Keeping it
  in a heap of its own packs that long lived, rarely written data together,
  away from the general purpose malloc heap.

**********************************************************************/
#include "ruby/internal/config.h"
#include <stddef.h>

/* Returned memory is aligned to 8 bytes. */
void *rb_iseq_heap_alloc(size_t size);
void *rb_iseq_heap_calloc(size_t size);
void *rb_iseq_heap_realloc(void *ptr, size_t size);
void rb_iseq_heap_free(void *ptr);
/* Free several at once; NULLs are skipped. */
void rb_iseq_heap_free_many(const void *const *ptrs, int n);
/* Bytes usable at ptr: at least what was asked for. */
size_t rb_iseq_heap_usable_size(const void *ptr);
/* Whether ptr points into the block which starts at block. */
int rb_iseq_heap_contains(const void *block, const void *ptr);
/* Bytes of the heap taken by ptr, including its header. */
size_t rb_iseq_heap_memsize(const void *ptr);

struct rb_iseq_heap_stat {
    size_t arenas;
    size_t arena_bytes;       /* mapped for arenas */
    size_t large_blocks;
    size_t large_bytes;       /* mapped for blocks too big for an arena */
    size_t live_blocks;
    size_t live_bytes;        /* taken by live blocks, including headers */
};
void rb_iseq_heap_stat(struct rb_iseq_heap_stat *stat);

#endif /* RUBY_ISEQ_HEAP_H */
