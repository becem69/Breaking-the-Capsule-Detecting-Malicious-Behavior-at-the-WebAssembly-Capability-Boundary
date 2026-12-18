(module
  (import "lab" "hash_step" (func $hash_step (param i32 i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 256) "HASH_OK")

  (func $sum_bytes (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $acc
          (i32.add
            (local.get $acc)
            (i32.load8_u (i32.add (local.get $ptr) (local.get $i)))
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
    (local.get $acc)
  )

  (func (export "run") (result i32)
    (local $acc i32)
    (local.set $acc (call $sum_bytes (i32.const 256) (i32.const 7)))
    (call $hash_step (i32.const 256) (i32.const 7) (local.get $acc))
  )
)
