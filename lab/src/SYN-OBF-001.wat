(module
  (import "lab" "emit_marker" (func $emit_marker (param i32 i32)))

  (memory (export "memory") 2)
  (data (i32.const 1024) "\44\43\56\50\52\48\58\5c")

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
    (call $decode_range (local.get $ptr) (i32.const 4))
  )

  (func $decode_second (param $ptr i32)
    (call $decode_range
      (i32.add (local.get $ptr) (i32.const 4))
      (i32.const 4)
    )
  )

  (func $unused_branch (result i32)
    (i32.const 99)
  )

  (func (export "run") (result i32)
    (call $decode_first (i32.const 1024))
    (call $decode_second (i32.const 1024))
    (call $emit_marker (i32.const 1024) (i32.const 8))
    (i32.const 8)
  )
)
