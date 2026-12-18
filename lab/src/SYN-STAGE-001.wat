(module
  (import "lab" "emit_marker" (func $emit_marker (param i32 i32)))

  (memory (export "memory") 1)
  (data (i32.const 128) "\79\7e\6b\6d\6f\75\65\61")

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
    (call $decode (i32.const 128) (i32.const 8))
    (call $emit_marker (i32.const 128) (i32.const 8))
    (i32.const 8)
  )
)
