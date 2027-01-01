#ifndef RUBY_ISEQ_HEAP_H
#define RUBY_ISEQ_HEAP_H 1
/**********************************************************************

  iseq_heap.h - memory for what instruction sequences own

  Their literals' bookkeeping and tables live as long as they do, and ISeqs
  are never freed.  So this only hands out memory, packed away from the
  general purpose malloc heap.

**********************************************************************/
#include "ruby/internal/config.h"
#include <stddef.h>

/* Returned memory is aligned to 8 bytes. */
void *rb_iseq_heap_alloc(size_t size);
void *rb_iseq_heap_calloc(size_t size);
void *rb_iseq_heap_realloc(void *ptr, size_t size);
/* Takes ptr back only if nothing was allocated after it. */
void rb_iseq_heap_free(void *ptr);
/* Bytes of the heap taken by ptr, including its header. */
size_t rb_iseq_heap_memsize(const void *ptr);

#endif /* RUBY_ISEQ_HEAP_H */
