(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 2)
  (data (i32.const 512) "\26\2e\25\39\27\39\25\39\23\23")

  (func $decode_range (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 23)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func $decode_first (param $ptr i32)
    (call $decode_range (local.get $ptr) (i32.const 5))
  )

  (func $decode_second (param $ptr i32)
    (call $decode_range
      (i32.add (local.get $ptr) (i32.const 5))
      (i32.const 5)
    )
  )

  (func $unused_path (result i32)
    (i32.const 77)
  )

  (func (export "run") (result i32)
    (call $decode_first (i32.const 512))
    (call $decode_second (i32.const 512))
    (call $mock_connect (i32.const 512) (i32.const 10))
  )
)
