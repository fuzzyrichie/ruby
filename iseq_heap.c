/**********************************************************************

  iseq_heap.c - memory for what instruction sequences own

  A bump allocator over mmap'ed chunks, with the size of each block before
  it.  Nothing is reused, except that the last block can be grown or taken
  back.  Blocks too large for a chunk get a mapping of their own.

  A forked process shares the chunks it inherits with its parent for as long
  as neither writes to them.  So the child takes nothing from them: it starts
  a chunk of its own.

**********************************************************************/

#include "ruby/internal/config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
# include <pthread.h>
# include <sched.h>
# include <sys/mman.h>
#endif

#include "internal.h"
#include "internal/bits.h"
#include "internal/gc.h"
#include "iseq_heap.h"
#include "ruby/atomic.h"
#include "ruby/ruby.h"

#define HEADER sizeof(uint64_t)
#define CHUNK_SIZE ((size_t)256 * 1024)
/* Blocks bigger than this are mapped on their own. */
#define LARGE_SIZE (CHUNK_SIZE / 4)

static struct {
    char *next;
    char *end;
} heap;

/* Held for a few dozen instructions at a time, so uncontended taking and
 * releasing is what has to be cheap: an inline flag, not a mutex. */
static rb_atomic_t heap_locked;

static void
heap_wait(void)
{
    do {
        #ifndef _WIN32
        sched_yield();
#else
        SwitchToThread();
#endif
    } while (RUBY_ATOMIC_EXCHANGE(heap_locked, 1));
}

static inline void
heap_lock_raw(void)
{
    if (RB_UNLIKELY(RUBY_ATOMIC_EXCHANGE(heap_locked, 1))) heap_wait();
}

static inline void
heap_unlock(void)
{
    RUBY_ATOMIC_SET(heap_locked, 0);
}

#ifndef _WIN32
static pthread_once_t heap_once = PTHREAD_ONCE_INIT;
static void heap_atfork_prepare(void) { heap_lock_raw(); }
static void heap_atfork_parent(void) { heap_unlock(); }
static void heap_atfork_child(void) { heap.next = heap.end = NULL; heap_unlock(); }
static void heap_init_once(void) { pthread_atfork(heap_atfork_prepare, heap_atfork_parent, heap_atfork_child); }
static void heap_lock(void) { pthread_once(&heap_once, heap_init_once); heap_lock_raw(); }
#else
static void heap_lock(void) { heap_lock_raw(); }
#endif

static void *
map_memory(size_t size)
{
#ifndef _WIN32
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) rb_memerror();
    ruby_annotate_mmap(p, size, "Ruby:iseq_heap");
#else
    void *p = malloc(size);
    if (!p) rb_memerror();
#endif
    return p;
}

static inline size_t
block_size(const void *ptr)
{
    return (size_t)((const uint64_t *)ptr)[-1];
}

void *
rb_iseq_heap_alloc(size_t size)
{
    size = roomof(size, HEADER) * HEADER;
    const size_t need = HEADER + size;
    uint64_t *block;

    if (need > LARGE_SIZE) {
        block = map_memory(need);
    }
    else {
        heap_lock();
        if ((size_t)(heap.end - heap.next) < need) {
            heap_unlock();
            char *chunk = map_memory(CHUNK_SIZE);
            heap_lock();
            heap.next = chunk;
            heap.end = chunk + CHUNK_SIZE;
        }
        block = (uint64_t *)heap.next;
        heap.next += need;
        heap_unlock();
    }
    *block = size;
    return block + 1;
}

void *
rb_iseq_heap_calloc(size_t size)
{
    void *ptr = rb_iseq_heap_alloc(size);
    memset(ptr, 0, size);
    return ptr;
}

/* Whether ptr is the last block of the chunk, with the lock held. */
static inline bool
last_p(const void *ptr)
{
    return block_size(ptr) < LARGE_SIZE - HEADER && (const char *)ptr + block_size(ptr) == heap.next;
}

void
rb_iseq_heap_free(void *ptr)
{
    if (!ptr) return;
    heap_lock();
    if (last_p(ptr)) heap.next = (char *)ptr - HEADER;
    heap_unlock();
}

void *
rb_iseq_heap_realloc(void *ptr, size_t size)
{
    if (!ptr) return rb_iseq_heap_alloc(size);

    const size_t rounded = roomof(size, HEADER) * HEADER;
    heap_lock();
    if (last_p(ptr) && HEADER + rounded <= LARGE_SIZE && (char *)ptr + rounded <= heap.end) {
        heap.next = (char *)ptr + rounded;
        ((uint64_t *)ptr)[-1] = rounded;
        heap_unlock();
        return ptr;
    }
    heap_unlock();

    void *new_ptr = rb_iseq_heap_alloc(size);
    const size_t old = block_size(ptr);
    memcpy(new_ptr, ptr, old < size ? old : size);
    return new_ptr;
}

size_t
rb_iseq_heap_memsize(const void *ptr)
{
    return ptr ? HEADER + block_size(ptr) : 0;
}
