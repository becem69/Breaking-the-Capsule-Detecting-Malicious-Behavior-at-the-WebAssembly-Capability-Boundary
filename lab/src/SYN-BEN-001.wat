(module
  (memory (export "memory") 1)
  (data (i32.const 16) "inert-benign")

  (func $sum (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
    (local.get $acc)
  )

  (func (export "run") (result i32)
    (call $sum (i32.const 10))
  )
)
