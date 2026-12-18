;; Minimal metered child worker module (planner / evaluator)
(module
  (func (export "run")
    (local $i i32)
    (loop $step
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $step (i32.lt_u (local.get $i) (i32.const 100)))
    )
  )
)
