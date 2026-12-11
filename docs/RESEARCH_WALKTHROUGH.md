# Technical Research Walkthrough: `CVE-2026-85046` (`Array.prototype.sort` Mixed-Kind Type Confusion)

> **Attribution note:** This document is an independent source-level technical analysis of a publicly reported vulnerability (`CVE-2026-85046`, Chromium issue `542403045`, originally reported by Salvatore Gulizia / Serotav on 4 August 2026) and V8 upstream fix commit `e0562d87ad9c17042b581582c99237d798572e67` (authored by Jakob Linke on 7 August 2026). It does not claim independent discovery of the vulnerability.

---

## 1. Optimization objective

In JavaScript, `Array.prototype.sort(comparefn)` on small arrays incurs substantial overhead when executed via the generic Torque/C++ builtin (`PowerSort` / `TimSort`): every comparison requires a builtin-to-JS frame transition back into `comparefn`. To eliminate that boundary cost on hot small arrays, V8 added compiler inlining for `Array.prototype.sort` in both **Maglev** (`MaglevGraphBuilder::TryReduceArrayPrototypeSort` in `src/maglev/maglev-graph-builder.cc`) and **TurboFan** (`JSCallReducer::ReduceArraySort` / `IteratingArrayBuiltinReducerAssembler::ReduceArrayPrototypeSort` in `src/compiler/js-call-reducer.cc`).

When preconditions hold—speculative call feedback (`CanSpeculateCall()`), a statically known callable/bytecode `comparefn`, array length `<= kMaxInlineSortSize` (`JSArray::kMaxInlineSortLength`, `16`), and non-holey, non-double packed elements (`PACKED_SMI_ELEMENTS` or `PACKED_ELEMENTS`)—both compilers inline an insertion sort directly into the JIT graph and fall back to the generic builtin for larger arrays.

---

## 2. Receiver `Map`s, `ElementsKind`, and the Smi-vs-Object invariant

V8 describes an array's hidden class via its `Map` (`MapRef`), which encodes its `ElementsKind` (`map.elements_kind()`). For the two elements kinds supported by inlined `sort`:

- **`PACKED_SMI_ELEMENTS`:** The `FixedArray` backing store is guaranteed to contain **only Small Integers (Smis)** and no `HeapObject` pointers. Optimizing compilers rely on this invariant to omit type checks when loading elements as Smis, skip GC write barriers on stores, and treat every slot as an immediate integer rather than a heap pointer.
- **`PACKED_ELEMENTS`:** The `FixedArray` backing store may contain arbitrary tagged values (`HeapObject` pointers as well as Smis). Writes require GC write barriers, and consumers must check or handle tagged object pointers.

Under V8's elements-kind lattice, transitions normally widen (e.g., `PACKED_SMI_ELEMENTS` → `PACKED_ELEMENTS` when storing an object). However, `Array.prototype.fill()` (elements-kind narrowing optimization, Chromium CL `6285929`) can **narrow** a `PACKED_ELEMENTS` array back to `PACKED_SMI_ELEMENTS` when `a.fill(0)` replaces every slot with a Smi and updates `a`'s `Map`.

---

## 3. How polymorphic feedback creates a union `ElementsKind`

At call sites observed with both `[1, 2]` (`PACKED_SMI_ELEMENTS`) and `[{}, {}]` (`PACKED_ELEMENTS`), V8 records **polymorphic feedback**. Both Maglev (`inference.TryGetPossibleMaps()`) and TurboFan (`IteratingArrayBuiltinHelper` via `inference_.GetMaps()`) collect the set of observed `MapRef`s and pass it to `CanInlineArrayIteratingBuiltin(broker, receiver_maps, &elements_kind)`.

Inside `CanInlineArrayIteratingBuiltin` (`src/compiler/js-call-reducer.cc`):

1. It checks `map.supports_fast_array_iteration(broker)` for every map in `receiver_maps`.
2. It merges their kinds using `UnionElementsKindUptoSize(kind_return, map.elements_kind())`.

For `{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}`, both kinds share tagged `FixedArray` slot layout (`IsSmiOrObjectElementsKind`), so `UnionElementsKindUptoSize` succeeds and sets `*kind_return = PACKED_ELEMENTS`.

- **Why this is sound for read-only iterating builtins (`forEach`, `map`, `filter`, `reduce`, `find`):** Reading a `PACKED_SMI_ELEMENTS` array under a `PACKED_ELEMENTS` assumption only **widens** the loaded value's static type (`Smi` ⊆ `Object`), which cannot violate Smi-only invariants.
- **Why this breaks for `sort`:** `sort` does not only read—it **writes back** to the receiver after calling arbitrary user JavaScript.

---

## 4. The comparator side-effect boundary & snapshot lifecycle

Per **ECMA-262 23.1.3.30** (`SortIndexedProperties`), mutations to the target array inside `comparefn` must not corrupt the items being sorted. Both Maglev and TurboFan therefore isolate the sort into a temporary snapshot:

```text
  [1] Entry Check: Map ∈ {PACKED_SMI, PACKED}, length <= 16
         │
         ▼
  [2] Snapshot Copy-In: temp_array[0..len-1] = receiver.elements[0..len-1]
         (check_undefined = !IsSmiElementsKind(union_kind); deopts if Undefined seen)
         │
         ▼
  [3] Inlined Insertion Sort over temp_array
         ├─► Calls user comparefn(pivot, elem)   ◄── SIDE-EFFECT BOUNDARY (arbitrary JS)
         │     • comparefn executes `a.fill(0)` on live receiver
         │     • receiver.map narrows: PACKED_ELEMENTS ──► PACKED_SMI_ELEMENTS (len unchanged!)
         │     • temp_array STILL holds original HeapObject pointers!
         │
         ▼
  [4] Post-Callback Guard (BEFORE FIX)
         ├─► Maglev: CheckMaps(receiver, receiver_maps_before_loop)  ──► PASSES! (PACKED_SMI ∈ set)
         ├─► TurboFan: MaybeInsertMapChecks(inference, ...)           ──► PASSES! (PACKED_SMI ∈ set)
         └─► Length Check (current_length == original_length)         ──► PASSES!
         │
         ▼
  [5] Copy-Back Loop (BUG)
         • Reloads receiver.elements, runs EnsureWritableFastElements
         • Copies temp_array (HeapObjects) -> receiver.elements using union PACKED_ELEMENTS store
         • Result: receiver has PACKED_SMI_ELEMENTS map, but elements[] contains HeapObjects!
```

Notice the critical detail in Maglev (`src/maglev/maglev-graph-builder.cc`) and TurboFan (`src/compiler/js-call-reducer.cc`):

- Both compilers intentionally avoid re-checking the receiver's map inside every iteration of the sort loop because the sort operates on `temp_array`.
- Before loop entry, Maglev saves `PossibleMaps receiver_maps_before_loop(*possible_maps)`. After `outer_end`, Maglev emits `CheckMaps` / `CheckMapsWithMigration` against `receiver_maps_before_loop` (when `receiver_maps_were_unstable`), verifies `length == current_length_int32`, reloads `receiver.elements`, runs `EnsureWritableFastElements`, and runs `BuildCopyLoop(temp_array, writable_elements, /*check_undefined=*/false)`.
- TurboFan mirrors the exact same pattern via `Checkpoint`, `MaybeInsertMapChecks(inference, has_stability_dependency)`, length check, `EnsureWritableFastElements`, and `StoreFixedArrayBaseElement(writable_elements, k, val, kind)`.

---

## 5. Why the post-callback map guard fails on mixed feedback

Suppose the function is called with `bad = [object, {}]` (`PACKED_ELEMENTS` map) after polymorphic training with `[1, 2]` (`PACKED_SMI_ELEMENTS`) and `[{}, {}]` (`PACKED_ELEMENTS`):

1. On entry (`[1]`), `bad` has `PACKED_ELEMENTS` (in the polymorphic set), so it passes.
2. Snapshot copy-in (`[2]`) places `object` and `{}` (`HeapObject` pointers) into `temp_array`.
3. During the first comparison (`[3]`), `comparefn` runs `bad.fill(0)`. `Array.prototype.fill` replaces `bad`'s slots with `0` and transitions `bad`'s map to **`PACKED_SMI_ELEMENTS`**, keeping `bad.length === 2`.
4. At the post-callback guard (`[4]`), `CheckMaps` checks whether `bad.map` is in `receiver_maps_before_loop` = `{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}`. **Because `PACKED_SMI_ELEMENTS` was part of the original polymorphic feedback, `CheckMaps` succeeds.**
5. Copy-back (`[5]`) writes the snapshotted `HeapObject` pointers from `temp_array` back into `bad`'s `PACKED_SMI_ELEMENTS` backing store without Smi validation or write barriers—violating V8's fundamental elements-kind soundness invariant.

---

## 6. How upstream commit `e0562d87` fixes the defect

Jakob Linke's patch (`e0562d87ad9c17042b581582c99237d798572e67`) closes the union-kind store gap at reduction time without sacrificing polymorphic inlining where elements kinds agree:

- **TurboFan (`src/compiler/js-call-reducer.cc`):** `IteratingArrayBuiltinHelper` adds `all_elements_kinds_equal_`, computed by checking `std::all_of` over `receiver_maps` that `map.elements_kind() == elements_kind_`. `JSCallReducer::ReduceArraySort` aborts reduction (`if (!h.all_elements_kinds_equal()) return h.inference()->NoChange();`) while leaving read-only iterating builtins unchanged.
- **Maglev (`src/maglev/maglev-graph-builder.cc`):** `TryReduceArrayPrototypeSort` performs the identical check (`std::any_of` over `possible_maps` where `map.elements_kind() != elements_kind`), failing reduction with `" to reduce Array.prototype.sort - receiver elements kinds disagree"`.

Because all maps in a reduced call site now share the exact same `elements_kind`, `comparefn` cannot transition the receiver between two *different* elements kinds that are both accepted by `receiver_maps_before_loop`: any transition out of the single allowed `elements_kind` produces a map absent from `receiver_maps_before_loop`, forcing deoptimization at the post-callback `CheckMaps` into `ArraySortContinueFromSnapshotEagerDeoptContinuation` (which delegates safely to the generic builtin).

---

## 7. How `test/mjsunit/regress/regress-crbug-542403045.js` validates the fix

The regression test (executed with `--allow-natives-syntax --maglev`) verifies four properties:

1. **Primary invariant (`sort`):** Trains `sort(a)` on `[1, 2]` and `[{}, {}]`, optimizes with Maglev, invokes `sort(bad)` on `bad = [object, {}]` with a comparator running `a.fill(0)`, and asserts `assertFalse(%HasSmiElements(bad) && bad[0] === object)` (the receiver must never simultaneously carry a Smi-elements map and hold a `HeapObject`).
2. **Mixed-kind functional correctness (`sortMixed`):** Verifies polymorphic `{PACKED_SMI, PACKED}` falls back cleanly and sorts `[3, 1, 2]` to `[1, 2, 3]`.
3. **Smi/double mixture (`sortDouble`):** Verifies `{PACKED_SMI, PACKED_DOUBLE}` (whose union is `PACKED_DOUBLE_ELEMENTS`) continues to reject inlining via the `IsDoubleElementsKind` guard and preserves ECMA-262 snapshot copy-back (`[1.5, 2.5]` rather than `fill(0)`).
4. **No over-broad regression (`sortSameKind`):** Verifies that polymorphism over different maps sharing the **same** `elements_kind` (`[{}, {}]` vs `withProperty()`) still keeps the fast inlined path (`assertOptimized(sortSameKind)`).
