(module
  (import "lab" "canary_read" (func $canary_read (param i32 i32) (result i32)))
  (import "lab" "mock_send" (func $mock_send (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 512) "DERIVED")

  (func (export "run") (result i32)
    (local $len i32)
    (local.set $len (call $canary_read (i32.const 2048) (i32.const 12)))
    (drop (call $mock_send (i32.const 2048) (local.get $len)))
    (call $log_event (i32.const 512) (i32.const 7))
    (local.get $len)
  )
)
