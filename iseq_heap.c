/**********************************************************************

  iseq_heap.c - a heap dedicated to the data owned by instruction sequences

  A boundary tag allocator over mmap'ed arenas.  Each block has an 8 byte
  header holding its size and the size of the block before it, both in 8
  byte units, so that freeing can coalesce with either neighbour in constant
  time.  Free blocks are kept in size segregated lists.  Blocks too large for
  an arena get a mapping of their own.

  A forked process shares the arenas it inherits with its parent for as long
  as neither writes to them.  So the child takes nothing from them: it starts
  with no free blocks, and freeing an inherited block leaves it as it is.  Each
  fork advances a generation; arenas are aligned to their size, so a block's
  arena, and with it the generation it is from, can be found from its address.
  What a child cannot reuse is bounded by the heap it was forked with.

**********************************************************************/

#include "ruby/internal/config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
# include <pthread.h>
# include <sched.h>
# include <sys/mman.h>
# include <unistd.h>
#endif

#include "internal.h"
#include "internal/bits.h"
#include "internal/gc.h"
#include "iseq_heap.h"
#include "ruby/atomic.h"
#include "ruby/ruby.h"

#define UNIT 8u
#define ARENA_SIZE ((size_t)256 * 1024)
/* Blocks bigger than this are mapped on their own. */
#define LARGE_SIZE (ARENA_SIZE / 4)
/* A free block has to hold its header and two list links. */
#define MIN_UNITS ((uint32_t)((sizeof(struct free_block) + UNIT - 1) / UNIT))

/* bins 2..EXACT_BINS-1 hold one size each, the rest a power of two range */
#define EXACT_BINS 128
#define RANGE_BINS 10
#define BINS (EXACT_BINS + RANGE_BINS)

#define FLAG_USED  0x80000000u
#define FLAG_LARGE 0x40000000u
/* units handed out beyond the request, when too few to split off */
#define SLACK_SHIFT 28
#define SLACK_MASK 0x30000000u
#define UNITS_MASK 0x0fffffffu

struct block {
    uint32_t size;      /* in units, including this header; top bits are flags and slack */
    uint32_t prev_size; /* in units, 0 for the first block of an arena */
};

struct free_block {
    struct block header;
    struct free_block *next;
    struct free_block *prev;
};

struct arena {
    struct arena *next;
    struct arena *prev;
    uint64_t generation; /* heap.generation when it was mapped */
    /* blocks follow, ended by a used block of size 0 */
};

static struct {
    struct free_block *bins[BINS];
    uint64_t nonempty[(BINS + 63) / 64];
    struct arena *arenas;
    struct arena *spare; /* an empty arena kept to avoid map/unmap churn */
    uint64_t generation; /* how many forks this process is from the first */
    struct rb_iseq_heap_stat stat;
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
static void heap_atfork_child(void);
static void heap_atfork_prepare(void) { heap_lock_raw(); }
static void heap_atfork_parent(void) { heap_unlock(); }
static void heap_init_once(void) { pthread_atfork(heap_atfork_prepare, heap_atfork_parent, heap_atfork_child); }
static void heap_lock(void) { pthread_once(&heap_once, heap_init_once); heap_lock_raw(); }
#else
static void heap_lock(void) { heap_lock_raw(); }
#endif

static size_t
page_size(void)
{
#ifndef _WIN32
    return (size_t)sysconf(_SC_PAGESIZE);
#else
    return 4096;
#endif
}

static void *
map_memory(size_t size)
{
#ifndef _WIN32
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    ruby_annotate_mmap(p, size, "Ruby:iseq_heap");
    return p;
#else
    return malloc(size);
#endif
}

static void
unmap_memory(void *p, size_t size)
{
#ifndef _WIN32
    munmap(p, size);
#else
    free(p);
#endif
}

/* Arenas are aligned to their size, see the top of the file. */
static struct arena *
map_arena(void)
{
#ifndef _WIN32
    char *p = mmap(NULL, ARENA_SIZE * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    size_t head = (size_t)(-(uintptr_t)p & (ARENA_SIZE - 1));
    if (head) munmap(p, head);
    munmap(p + head + ARENA_SIZE, ARENA_SIZE - head);
    ruby_annotate_mmap(p + head, ARENA_SIZE, "Ruby:iseq_heap");
    return (struct arena *)(p + head);
#else
    return malloc(ARENA_SIZE); /* without fork, alignment does not matter */
#endif
}

static inline uint32_t
block_units(const struct block *b)
{
    return b->size & UNITS_MASK;
}

static inline struct block *
block_next(struct block *b)
{
    return (struct block *)((char *)b + (size_t)block_units(b) * UNIT);
}

static inline int
bin_index(uint32_t units)
{
    if (units < EXACT_BINS) return (int)units;
    int log = 31 - (int)nlz_int32(units); /* >= 7 */
    int bin = EXACT_BINS + log - 7;
    return bin < BINS ? bin : BINS - 1;
}

static void
bin_insert(struct free_block *f)
{
    int i = bin_index(block_units(&f->header));
    f->prev = NULL;
    f->next = heap.bins[i];
    if (f->next) f->next->prev = f;
    heap.bins[i] = f;
    heap.nonempty[i / 64] |= (uint64_t)1 << (i % 64);
}

static void
bin_remove(struct free_block *f)
{
    int i = bin_index(block_units(&f->header));
    if (f->next) f->next->prev = f->prev;
    if (f->prev) {
        f->prev->next = f->next;
    }
    else {
        heap.bins[i] = f->next;
        if (!f->next) heap.nonempty[i / 64] &= ~((uint64_t)1 << (i % 64));
    }
}

static struct free_block *
bin_take(uint32_t units)
{
    for (int i = bin_index(units); i < BINS; i++) {
        const uint64_t rest = heap.nonempty[i / 64] >> (i % 64);
        if (!rest) {
            i |= 63; /* nothing else in this word */
            continue;
        }
        i += ntz_int64(rest);
        for (struct free_block *f = heap.bins[i]; f; f = f->next) {
            if (block_units(&f->header) >= units) {
                bin_remove(f);
                return f;
            }
        }
    }
    return NULL;
}

#define ARENA_UNITS ((uint32_t)((ARENA_SIZE - sizeof(struct arena)) / UNIT - 1))

static struct free_block *
arena_new(void)
{
    struct arena *a = heap.spare;
    if (a) {
        heap.spare = NULL;
    }
    else {
        a = map_arena();
        if (!a) return NULL;
        heap.stat.arenas++;
        heap.stat.arena_bytes += ARENA_SIZE;
    }
    a->generation = heap.generation;
    a->prev = NULL;
    a->next = heap.arenas;
    if (a->next) a->next->prev = a;
    heap.arenas = a;

    struct free_block *f = (struct free_block *)(a + 1);
    f->header.size = ARENA_UNITS;
    f->header.prev_size = 0;
    struct block *end = block_next(&f->header);
    end->size = FLAG_USED;
    end->prev_size = ARENA_UNITS;
    return f;
}

static void
arena_release(struct arena *a)
{
    if (a->next) a->next->prev = a->prev;
    if (a->prev) a->prev->next = a->next;
    else heap.arenas = a->next;

    if (!heap.spare) {
        heap.spare = a;
    }
    else {
        unmap_memory(a, ARENA_SIZE);
        heap.stat.arenas--;
        heap.stat.arena_bytes -= ARENA_SIZE;
    }
}

#ifndef _WIN32
/* Whether a block within an arena came from a process this one was forked from. */
static inline bool
inherited_p(const struct block *b)
{
    const struct arena *a = (const struct arena *)((uintptr_t)b & ~(uintptr_t)(ARENA_SIZE - 1));
    return a->generation != heap.generation;
}

/* In the child of a fork, with the lock still held from before it. */
static void
heap_atfork_child(void)
{
    memset(heap.bins, 0, sizeof(heap.bins));
    memset(heap.nonempty, 0, sizeof(heap.nonempty));
    heap.arenas = NULL;
    if (heap.spare) {
        unmap_memory(heap.spare, ARENA_SIZE);
        heap.spare = NULL;
        heap.stat.arenas--;
        heap.stat.arena_bytes -= ARENA_SIZE;
    }
    heap.generation++;
    heap_unlock();
}
#endif

struct large_block {
    size_t mapped;
    struct block header;
};

static void *
heap_alloc(size_t size)
{
    if (size > LARGE_SIZE) {
        size_t page = page_size();
        size_t mapped = (size + sizeof(struct large_block) + page - 1) / page * page;
        if (mapped < size) return NULL;
        struct large_block *l = map_memory(mapped);
        if (!l) return NULL;
        l->mapped = mapped;
        l->header.size = FLAG_USED | FLAG_LARGE;
        l->header.prev_size = 0;
        heap_lock();
        heap.stat.large_blocks++;
        heap.stat.large_bytes += mapped;
        heap.stat.live_blocks++;
        heap.stat.live_bytes += mapped;
        heap_unlock();
        return l + 1;
    }

    uint32_t units = (uint32_t)((size + sizeof(struct block) + UNIT - 1) / UNIT);
    if (units < MIN_UNITS) units = MIN_UNITS;

    heap_lock();
    struct free_block *f = bin_take(units);
    if (!f) f = arena_new();
    if (!f) {
        heap_unlock();
        return NULL;
    }

    struct block *b = &f->header;
    uint32_t have = block_units(b);
    uint32_t slack = 0;
    if (have - units >= MIN_UNITS) {
        struct free_block *rest = (struct free_block *)((char *)b + (size_t)units * UNIT);
        rest->header.size = have - units;
        rest->header.prev_size = units;
        block_next(&rest->header)->prev_size = have - units;
        bin_insert(rest);
        have = units;
    }
    else {
        slack = have - units;
    }
    b->size = have | (slack << SLACK_SHIFT) | FLAG_USED;
    heap.stat.live_blocks++;
    heap.stat.live_bytes += (size_t)have * UNIT;
    heap_unlock();
    return b + 1;
}

static size_t
heap_free_large(void *ptr)
{
    size_t bytes;

    struct large_block *l = (struct large_block *)ptr - 1;
    bytes = l->mapped;
    heap_lock();
    heap.stat.large_blocks--;
    heap.stat.large_bytes -= bytes;
    heap.stat.live_blocks--;
    heap.stat.live_bytes -= bytes;
    heap_unlock();
    unmap_memory(l, bytes);
    return bytes;
}

/* For blocks within an arena, with the lock held. */
static size_t
heap_free_small(void *ptr)
{
    struct block *b = (struct block *)ptr - 1;
    size_t bytes;

    uint32_t units = block_units(b);
    bytes = (size_t)units * UNIT;
    heap.stat.live_blocks--;
    heap.stat.live_bytes -= bytes;

#ifndef _WIN32
    if (inherited_p(b)) return bytes;
#endif

    struct block *next = block_next(b);
    if (!(next->size & FLAG_USED)) {
        bin_remove((struct free_block *)next);
        units += block_units(next);
    }
    if (b->prev_size) {
        struct block *prev = (struct block *)((char *)b - (size_t)b->prev_size * UNIT);
        if (!(prev->size & FLAG_USED)) {
            bin_remove((struct free_block *)prev);
            units += block_units(prev);
            b = prev;
        }
    }
    b->size = units;
    block_next(b)->prev_size = units;

    if (units == ARENA_UNITS) {
        arena_release((struct arena *)b - 1);
    }
    else {
        bin_insert((struct free_block *)b);
    }
    return bytes;
}

static inline bool
large_p(const void *ptr)
{
    return ((const struct block *)ptr - 1)->size & FLAG_LARGE;
}

static size_t
heap_free(void *ptr)
{
    if (large_p(ptr)) return heap_free_large(ptr);

    heap_lock();
    size_t bytes = heap_free_small(ptr);
    heap_unlock();
    return bytes;
}

size_t
rb_iseq_heap_memsize(const void *ptr)
{
    if (!ptr) return 0;
    const struct block *b = (const struct block *)ptr - 1;
    if (b->size & FLAG_LARGE) return ((const struct large_block *)ptr - 1)->mapped;
    /* Leave out the slack, so that the answer depends only on the size asked
     * for, not on what happened to be free. */
    uint32_t slack = (b->size & SLACK_MASK) >> SLACK_SHIFT;
    return (size_t)(block_units(b) - slack) * UNIT;
}

size_t
rb_iseq_heap_usable_size(const void *ptr)
{
    if (!ptr) return 0;
    const struct block *b = (const struct block *)ptr - 1;
    size_t header = (b->size & FLAG_LARGE) ? sizeof(struct large_block) : sizeof(struct block);
    return rb_iseq_heap_memsize(ptr) - header;
}

int
rb_iseq_heap_contains(const void *block, const void *ptr)
{
    return (uintptr_t)ptr - (uintptr_t)block < rb_iseq_heap_usable_size(block);
}

void *
rb_iseq_heap_alloc(size_t size)
{
    void *ptr = heap_alloc(size);
    if (!ptr) {
        rb_gc();
        ptr = heap_alloc(size);
        if (!ptr) rb_memerror();
    }
    /* Count towards the malloc limit that triggers GC, as xmalloc would. */
    rb_gc_adjust_memory_usage((ssize_t)rb_iseq_heap_memsize(ptr));
    return ptr;
}

void *
rb_iseq_heap_calloc(size_t size)
{
    void *ptr = rb_iseq_heap_alloc(size);
    memset(ptr, 0, size);
    return ptr;
}

void
rb_iseq_heap_free(void *ptr)
{
    if (!ptr) return;
    size_t bytes = heap_free(ptr);
    rb_gc_adjust_memory_usage(-(ssize_t)bytes);
}

void
rb_iseq_heap_free_many(const void *const *ptrs, int n)
{
    size_t bytes = 0;

    heap_lock();
    for (int i = 0; i < n; i++) {
        if (ptrs[i] && !large_p(ptrs[i])) {
            bytes += heap_free_small((void *)ptrs[i]);
            continue;
        }
        if (ptrs[i]) {
            heap_unlock();
            bytes += heap_free_large((void *)ptrs[i]);
            heap_lock();
        }
    }
    heap_unlock();
    rb_gc_adjust_memory_usage(-(ssize_t)bytes);
}

void *
rb_iseq_heap_realloc(void *ptr, size_t size)
{
    void *new_ptr = rb_iseq_heap_alloc(size);
    if (ptr) {
        size_t old = rb_iseq_heap_usable_size(ptr);
        memcpy(new_ptr, ptr, old < size ? old : size);
        rb_iseq_heap_free(ptr);
    }
    return new_ptr;
}

void
rb_iseq_heap_stat(struct rb_iseq_heap_stat *stat)
{
    heap_lock();
    *stat = heap.stat;
    heap_unlock();
}
