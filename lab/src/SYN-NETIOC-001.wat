(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 256) "\1b\13\18\04\1a\04\18\04\1e\1e")

  (func $decode (param $ptr i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $i))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
            (i32.const 42)
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run") (result i32)
    (call $decode (i32.const 256) (i32.const 10))
    (call $mock_connect (i32.const 256) (i32.const 10))
  )
)
