/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2022-2023 The crypto-auditing developers. */

#include "vmlinux.h"

/* bpf_helpers.h from libbpf 1.6 had a conflicting declaration of
 * bpf_stream_vprintk.
 */
#include <bpf/libbpf_version.h>
#if defined(LIBBPF_MAJOR_VERSION) && defined(LIBBPF_MINOR_VERSION) &&	\
  LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION == 6
# define bpf_stream_vprintk bpf_stream_vprintk_UNUSED
#endif

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/usdt.bpf.h>
#include "audit.h"

#define DEBUG(format, ...)					\
  bpf_trace_printk ("%s: " format, sizeof("%s: " format),	\
		    __PRETTY_FUNCTION__, __VA_ARGS__)

#define MAX_EVENTS 16
#define DATA_TYPE_WORD (unsigned long)-2
#define DATA_TYPE_STRING (unsigned long)-1

struct crypto_auditing_data {
  char *key_ptr;
  void *value_ptr;
  unsigned long value_size;
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024 /* 256 KB */);
} ringbuf SEC(".maps");

/* Number of bytes pending in the ring buffer above which the consumer
 * is woken up; 0 means waking it up on every record.  This is set by
 * the agent before loading, and if non-zero, the agent also polls the
 * ring buffer periodically.
 */
const volatile u64 wakeup_threshold = 0;

static __always_inline u64
wakeup_flags (void)
{
  if (!wakeup_threshold)
    return 0;

  return bpf_ringbuf_query (&ringbuf, BPF_RB_AVAIL_DATA) >= wakeup_threshold
    ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
}

/* Origin (build-ID) of each library the probes are attached to,
 * indexed by the USDT cookie.  As a uprobe is attached to a specific
 * inode, the build-ID is fixed for the lifetime of the attachment and
 * can be read in user space beforehand.
 */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);	/* overridden by the number of libraries */
  __type(key, u32);
  __type(value, struct audit_build_id_st);
} origins SEC(".maps");

static __always_inline void
populate_event_header (struct audit_event_header_st *header,
		       audit_event_type_t type,
		       size_t size,
		       long context)
{
  header->size = size;
  header->type = type;
  header->pid_tgid = bpf_get_current_pid_tgid ();
  header->context = context;
  header->ktime = bpf_ktime_get_boot_ns ();
}

static __always_inline long
get_current_executable (char *buf, size_t size_of_buf)
{
  struct task_struct *task = (struct task_struct *)bpf_get_current_task ();
  struct file *file = BPF_CORE_READ(task, mm, exe_file);
  struct path *path = __builtin_preserve_access_index (&file->f_path);
  struct dentry *dentry = BPF_CORE_READ(path, dentry);
  unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
  u32 len = BPF_CORE_READ(dentry, d_name.len);
  len += 1; /* for the terminating NUL byte */
  if (len > MAX_EXECUTABLE_SIZE)
    len = MAX_EXECUTABLE_SIZE;
  return bpf_probe_read_kernel_str (buf, len, name);
}

static __always_inline long
record_new_context (struct pt_regs *ctx, long context, long parent)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  if (!parent)
    {
      DEBUG ("parent must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  struct audit_new_context_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_new_context_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->header,
			 AUDIT_EVENT_NEW_CONTEXT,
			 sizeof(*event),
			 context);
  event->parent = parent;

  u32 key = bpf_usdt_cookie (ctx);
  struct audit_build_id_st *origin = bpf_map_lookup_elem (&origins, &key);
  if (origin)
    event->origin = *origin;
  else
    {
      DEBUG ("unknown origin: %u\n", key);
      event->origin.size = 0;
    }

  err = get_current_executable (event->executable, sizeof(event->executable));
  if (err < 0)
    DEBUG ("unable to get current executable: %ld\n", err);

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;
}

static __always_inline long
record_release_context (struct pt_regs *ctx, long context)
{
  /* We follow the same sementics as free; a NULL context means the
   * context is not used anymore; skip it without treating it as an
   * error.
   */
  if (!context)
    return 0;

  struct audit_release_context_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_release_context_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->header,
			 AUDIT_EVENT_RELEASE_CONTEXT,
			 sizeof(*event),
			 context);

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;
}

static __always_inline long
read_user (void *dst, u32 size, const void *unsafe_ptr)
{
  return bpf_copy_from_user (dst, size, unsafe_ptr);
}

static __always_inline long
read_user_str (void *dst, u32 size, const void *unsafe_ptr)
{
  /* bpf_copy_from_user_str was introduced in kernel v6.12, check if
   * it is available or falls back to bpf_copy_from_user with extra
   * NUL-termination.
   */
  if (bpf_ksym_exists (bpf_copy_from_user_str))
    return bpf_copy_from_user_str (dst, size, unsafe_ptr, BPF_ANY);
  else
    {
      if (!size)
	return -EINVAL;

      long err = bpf_copy_from_user (dst, size, unsafe_ptr);
      if (err < 0)
	return err;

      ((u8 *)dst)[size - 1] = '\0';

      /* Return the length including the NUL, as
       * bpf_copy_from_user_str does.
       */
      for (u32 i = 0; i < size; i++)
	if (((u8 *)dst)[i] == '\0')
	  return i + 1;
      return size;
    }
}

static __always_inline long
record_word_data (struct pt_regs *ctx, long context, const char *key_ptr,
		  long value)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  struct audit_word_data_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_word_data_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->base.header,
			 AUDIT_EVENT_DATA,
			 sizeof(*event),
			 context);

  event->base.type = AUDIT_DATA_WORD;
  err = read_user_str (event->base.key, KEY_SIZE, (const void *)key_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read event key: %ld\n", err);
      goto error;
    }
  event->value = value;

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;

 error:
  bpf_ringbuf_discard (event, 0);
  return err;
}

static __always_inline long
record_string_data (struct pt_regs *ctx, long context, const char *key_ptr,
		    const char *value_ptr)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  /* A NULL value means the data is not available, e.g., the hash
   * algorithm is not yet determined; skip it without treating it as
   * an error.
   */
  if (!value_ptr)
    return 0;

  struct audit_blob_data_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_blob_data_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->base.header,
			 AUDIT_EVENT_DATA,
			 sizeof(*event),
			 context);

  event->base.type = AUDIT_DATA_STRING;
  err = read_user_str (event->base.key, KEY_SIZE, (const void *)key_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read event key: %ld\n", err);
      goto error;
    }

  err = read_user_str (event->value, VALUE_SIZE, (const void *)value_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read event data: %ld\n", err);
      goto error;
    }

  event->size = (unsigned long)err;

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;

 error:
  bpf_ringbuf_discard (event, wakeup_flags ());
  return err;
}

static __always_inline long
record_blob_data (struct pt_regs *ctx, long context, const char *key_ptr)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  long value;
  err = bpf_usdt_arg (ctx, 3, &value);
  if (err < 0)
    {
      DEBUG ("unable to determine value size: %ld\n", err);
      return err;
    }
  if (value < 0 || value > VALUE_SIZE)
    {
      DEBUG ("value size out of range: %ld\n", value);
      return -EINVAL;
    }
  unsigned long value_size = (unsigned long)value;

  struct audit_blob_data_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_blob_data_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->base.header,
			 AUDIT_EVENT_DATA,
			 sizeof(*event),
			 context);

  event->base.type = AUDIT_DATA_BLOB;
  err = read_user_str (event->base.key, KEY_SIZE, (const void *)key_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read event key: %ld\n", err);
      goto error;
    }

  if (value_size > 0)
    {
      long value_ptr;

      err = bpf_usdt_arg (ctx, 2, &value_ptr);
      if (err < 0)
	{
	  DEBUG ("unable to read value: %ld\n", err);
	  goto error;
	}

      err = read_user (event->value, value_size, (const void *)value_ptr);
      if (err < 0)
	{
	  DEBUG ("unable to read event data: %ld\n", err);
	  goto error;
	}
    }

  event->size = value_size;

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;

 error:
  bpf_ringbuf_discard (event, wakeup_flags ());
  return err;
}

/* This is similar to record_blob_data but always assumes VALUE_PTR is
 * present.
 */
static __always_inline long
record_blob_data_explicit (struct pt_regs *ctx, long context, const char *key_ptr,
			   const void *value_ptr, unsigned long value_size)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  if (value_size > VALUE_SIZE)
    {
      DEBUG ("value size out of range: %lu\n", value_size);
      return -EINVAL;
    }

  struct audit_blob_data_event_st *event =
    bpf_ringbuf_reserve (&ringbuf,
			 sizeof(struct audit_blob_data_event_st),
			 0);
  if (!event)
    {
      DEBUG ("unable to allocate ringbuf entry: %d\n", -ENOMEM);
      return -ENOMEM;
    }

  populate_event_header (&event->base.header,
			 AUDIT_EVENT_DATA,
			 sizeof(*event),
			 context);

  event->base.type = AUDIT_DATA_BLOB;
  err = read_user_str (event->base.key, KEY_SIZE, (const void *)key_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read event key: %ld\n", err);
      goto error;
    }

  if (value_size > 0)
    {
      err = read_user (event->value, value_size, (const void *)value_ptr);
      if (err < 0)
	{
	  DEBUG ("unable to read event data: %ld\n", err);
	  goto error;
	}
    }

  event->size = value_size;

  bpf_ringbuf_submit (event, wakeup_flags ());
  return 0;

 error:
  bpf_ringbuf_discard (event, wakeup_flags ());
  return err;
}

static __always_inline long
record_data (struct pt_regs *ctx,
	     long context,
	     const struct crypto_auditing_data *array_ptr,
	     unsigned long array_size)
{
  /* Older verifiers (before 6.3) require the stack memory passed to
   * bpf_copy_from_user to be initialized if the size is not constant.
   */
  struct crypto_auditing_data events[MAX_EVENTS] = {};
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  if (array_size > MAX_EVENTS)
    {
      DEBUG ("value size out of range: %lu\n", array_size);
      return -EINVAL;
    }

  err = read_user (events,
		   array_size * sizeof (struct crypto_auditing_data),
		   array_ptr);
  if (err < 0)
    {
      DEBUG ("unable to read from data array: %ld\n", err);
      return err;
    }

  /* Use a constant bound: older verifiers cannot always prove from
   * ARRAY_SIZE that I stays inside EVENTS.
   */
  for (unsigned long i = 0; i < MAX_EVENTS; i++)
    {
      if (i >= array_size)
	break;

      switch (events[i].value_size)
	{
	case DATA_TYPE_WORD:
	  err = record_word_data (ctx, context,
				  events[i].key_ptr,
				  (long) events[i].value_ptr);
	  if (err < 0)
	    DEBUG ("unable to process word data: %ld\n", err);
	  break;

	case DATA_TYPE_STRING:
	  err = record_string_data (ctx, context,
				    events[i].key_ptr,
				    (const char *) events[i].value_ptr);
	  if (err < 0)
	    DEBUG ("unable to process string data: %ld\n", err);
	  break;

	default:
	  err = record_blob_data_explicit (ctx, context,
					   events[i].key_ptr,
					   events[i].value_ptr,
					   events[i].value_size);
	  if (err < 0)
	    DEBUG ("unable to process blob data: %ld\n", err);
	  break;
	}

      if (err < 0)
	break;
    }

  return err;
}

static __always_inline long
record_new_context_with_data (struct pt_regs *ctx, long context, long parent,
			      struct crypto_auditing_data *array_ptr,
			      unsigned long array_size)
{
  long err;

  if (!context)
    {
      DEBUG ("context must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  if (!parent)
    {
      DEBUG ("parent must not be zero: %d\n", -EINVAL);
      return -EINVAL;
    }

  err = record_new_context (ctx, context, parent);
  if (err < 0)
    return err;

  return record_data (ctx, context, array_ptr, array_size);
}

SEC("usdt")
int
BPF_USDT(new_context, long context, long parent)
{
  return record_new_context (ctx, context, parent);
}

SEC("usdt")
int
BPF_USDT(word_data, long context, const char *key_ptr, long value)
{
  return record_word_data (ctx, context, key_ptr, value);
}

SEC("usdt")
int
BPF_USDT(string_data, long context, const char *key_ptr,
	 const char *value_ptr)
{
  return record_string_data (ctx, context, key_ptr, value_ptr);
}

SEC("usdt")
int
BPF_USDT(blob_data, long context, const char *key_ptr)
{
  return record_blob_data (ctx, context, key_ptr);
}

SEC("usdt")
int
BPF_USDT(data, long context, const struct crypto_auditing_data *array_ptr,
	 unsigned long array_size)
{
  return record_data (ctx, context, array_ptr, array_size);
}

SEC("usdt")
int
BPF_USDT(new_context_with_data, long context, long parent,
	 void *array_ptr, unsigned long array_size)
{
  return record_new_context_with_data (ctx, context, parent, array_ptr,
				       array_size);
}

SEC("usdt")
int
BPF_USDT(release_context, long context)
{
  return record_release_context (ctx, context);
}

char LICENSE[] SEC("license") = "GPL";
