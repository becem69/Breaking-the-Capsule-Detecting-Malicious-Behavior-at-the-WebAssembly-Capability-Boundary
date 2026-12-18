(module
  (import "lab" "mock_send" (func $mock_send (param i32 i32) (result i32)))
  (import "lab" "log_event" (func $log_event (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 64) "INERT_PAYLOAD")

  (func (export "run") (result i32)
    (local $sent i32)
    (local.set $sent (call $mock_send (i32.const 64) (i32.const 13)))
    (call $log_event (i32.const 64) (i32.const 13))
    (local.get $sent)
  )
)
