# suppaftp 6.3.0 (patched)

An unmodified copy of [suppaftp](https://github.com/veeso/suppaftp) 6.3.0 (MIT / Apache-2.0),
except for one change in `src/sync_ftp/mod.rs`: in active mode, the accepted data socket is
switched back to blocking mode. On Windows it inherits the listener's non-blocking mode, so
reading a listing or file failed with "Response contains an invalid syntax".
