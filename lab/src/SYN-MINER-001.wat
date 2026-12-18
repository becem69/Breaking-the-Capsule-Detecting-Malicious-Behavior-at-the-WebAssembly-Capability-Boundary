(module
  (import "lab" "work_tick" (func $work_tick (param i32)))

  (memory (export "memory") 1)

  (func $burn (param $rounds i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $rounds)))
        (local.set $acc (i32.xor (local.get $acc) (local.get $i)))
        (if (i32.eqz (i32.rem_u (local.get $i) (i32.const 100)))
          (then (call $work_tick (local.get $i)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func (export "run")
    (call $burn (i32.const 1000))
  )
)
