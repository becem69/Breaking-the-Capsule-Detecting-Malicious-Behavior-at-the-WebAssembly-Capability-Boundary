(module
  (import "lab" "canary_read" (func $canary_read (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)

  (func (export "run") (result i32)
    (local $len i32)
    (local.set $len (call $canary_read (i32.const 1024) (i32.const 16)))
    (call $log_event (i32.const 1024) (local.get $len))
    (local.get $len)
  )
)
