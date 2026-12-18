(module
  (import "lab" "mock_connect" (func $mock_connect (param i32 i32) (result i32)))

  (memory (export "memory") 2)
  (data (i32.const 768) "\05\05\1f\03\1f")
  (data (i32.const 773) "\01\1f\03\08\00")

  (func $decode_layered (param $src_end i32) (param $dst i32) (param $len i32)
    (local $i i32)
    (local $src i32)
    (local.set $src (local.get $src_end))
    (block $done
      (loop $again
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.xor
            (i32.load8_u (local.get $src))
            (i32.const 49)
          )
        )
        (local.set $src (i32.sub (local.get $src) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $again)
      )
    )
  )

  (func $decoy_one (result i32)
    (i32.const 11)
  )

  (func $decoy_two (result i32)
    (i32.const 22)
  )

  (func (export "run") (result i32)
    (call $decode_layered (i32.const 777) (i32.const 1024) (i32.const 10))
    (call $mock_connect (i32.const 1024) (i32.const 10))
  )
)
