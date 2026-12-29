-- Strict post-merge checks for a system trace plus Anettrace metadata.
SELECT
  (SELECT COUNT(*) FROM slice WHERE category GLOB 'anettrace*')
    AS anettrace_events,
  (SELECT COUNT(*) FROM slice WHERE category GLOB 'anettrace.packet*')
    AS packet_events,
  (SELECT COUNT(*) FROM slice WHERE category = 'anettrace.socket')
    AS socket_events,
  (SELECT COUNT(*) FROM thread_state) AS thread_states,
  (
    SELECT COUNT(*)
    FROM slice s
    JOIN thread_track tt ON s.track_id = tt.id
    JOIN thread_state st ON st.utid = tt.utid
    WHERE s.category GLOB 'anettrace.packet*'
      AND st.ts <= s.ts
      AND (st.dur = -1 OR st.ts + st.dur >= s.ts)
  ) AS packet_events_with_thread_state,
  (
    SELECT COALESCE(SUM(value), 0)
    FROM stats
    WHERE name = 'clock_sync_unrelatable_clock_domains'
  ) AS clock_sync_unrelatable_clock_domains,
  (
    SELECT COALESCE(SUM(value), 0)
    FROM stats
    WHERE name = 'clock_sync_failure_no_path'
  ) AS clock_sync_failure_no_path,
  (
    SELECT COALESCE(SUM(value), 0)
    FROM stats
    WHERE name = 'trace_sorter_negative_timestamp_dropped'
  ) AS trace_sorter_negative_timestamp_dropped,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name = 'traced_buf_bytes_overwritten') AS overwritten_bytes,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name IN ('traced_buf_chunks_overwritten', 'traced_buf_chunks_discarded'))
    AS lost_buffer_chunks,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name IN ('ftrace_cpu_overrun_delta', 'ftrace_cpu_commit_overrun_delta',
                  'ftrace_cpu_dropped_events_delta')
     AND value > 0) AS lost_ftrace_events,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name = 'ftrace_setup_errors') AS ftrace_setup_errors,
  (SELECT COUNT(*) FROM metadata WHERE name = 'ftrace_setup_errors'
   AND str_value GLOB '*sched/sched_switch*') AS missing_sched_switch,
  (SELECT MAX(COALESCE(MAX(CAST(extract_arg(arg_set_id, 'debug.lost_events') AS INT)), 0),
              COALESCE(MAX(CAST(extract_arg(arg_set_id, 'debug.queue_lost_events') AS INT)), 0))
   FROM slice WHERE category GLOB 'anettrace*' AND name IN ('trace_end', 'capture_queue'))
    AS network_lost_events,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE severity = 'data_loss' AND value > 0) AS data_loss_total,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name = 'sorter_push_event_out_of_order') AS sorter_push_event_out_of_order,
  (SELECT COALESCE(SUM(value), 0) FROM stats
   WHERE name = 'systrace_parse_failure') AS systrace_parse_failures,
  -- Some Oplus kernels emit a counter name without its required value.
  -- Keep the raw print events and account for precisely these malformed rows.
  (SELECT COUNT(*) FROM ftrace_event WHERE name = 'print'
   AND trim(extract_arg(arg_set_id, 'buf'), char(10) || char(13) || ' ')
       GLOB 'C|[0-9]*|oplus_adfr_display_id'
   AND length(extract_arg(arg_set_id, 'buf')) -
       length(replace(extract_arg(arg_set_id, 'buf'), '|', '')) = 2)
    AS oplus_counters_without_value,
  (
    SELECT COALESCE(SUM(value), 0)
    FROM stats
    WHERE severity = 'error' AND value > 0
  ) AS error_stats_total;
