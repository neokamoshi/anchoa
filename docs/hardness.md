# ANCHOA hardness (measured)

- m = 35791291 = 1 + 2*3^2*5*17*149*157, DELTA = 11958875, seal target = DELTA + 30*m = 1085697605
- n = 256 items, k = 20 selected, 3 constraints (r, s, z)




## A. wallet-side sealing sweep

- wallet 0: 0.0015s, attempts t=0, kind=2swap
- wallet 1: 0.0920s, attempts t=68, kind=2swap
- wallet 2: 0.1055s, attempts t=79, kind=2swap
- wallet 3: 0.0129s, attempts t=9, kind=2swap
- wallet 4: 0.1154s, attempts t=86, kind=2swap
- wallet 5: 0.0715s, attempts t=53, kind=2swap
- wallet 6: 0.0401s, attempts t=29, kind=2swap
- wallet 7: 0.0234s, attempts t=17, kind=2swap
- wallet 8: 0.0175s, attempts t=12, kind=2swap
- wallet 9: 0.0536s, attempts t=40, kind=2swap
- wallet 10: 0.0181s, attempts t=13, kind=2swap
- wallet 11: 0.0660s, attempts t=49, kind=2swap

## B. sampling (generic 'find any subset')

- 200000 random subsets: 0 hits, measured p = 0.000e+00, model p = 1/2^88.2


## C. Schroeppel-Shamir (measured on reduced instances)

- n=32, k=12: 128 steps in 0.000s (3.07e+06/s), found=True
- n=48, k=16: 512 steps in 0.000s (2.8e+06/s), found=True
- n=64, k=20: 2048 steps in 0.001s (2.37e+06/s), found=True

## D. LLL on the CJLZ lattice (dim n+4, det m^3)

- n=16, dim=20: 1.53s, found {0,1} solution = False, shortest ~2^36.1403431345179
- n=24, dim=28: 8.67s, found {0,1} solution = False, shortest ~2^36.1403431345179
- n=32, dim=36: 30.96s, found {0,1} solution = False, shortest ~2^36.1403431345179
- n=40, dim=44: 89.10s, found {0,1} solution = False, shortest ~2^36.1403431345179

## E. analytic generic costs (log2)

- E_analytic_n256_k20:
    - n_items: 256
    - k_selected: 20
    - modulus: 35791291
    - candidate_space_bits: 97.82359428838203
    - target_space_bits: 88.24509990546349
    - expected_solutions: 9.578494382918535
    - sampling_2exp: 88.24509990546349
    - dp_n_times_targets_2exp: 96.24509990546349
    - schroeppel_shamir_2exp: 128.0
    - hj_2010_2exp: 86.272
    - wagner_generalized_2exp: 64.0
    - grover_on_candidates_2exp: 48.91179714419101
    - grover_on_all_subsets_2exp: 128.0
    - shor: n/a - no DLP/lattice in the security path
    - lll_density_n_over_logmod: 10.202005589887428
- E_analytic_n64_k20:
    - n_items: 64
    - k_selected: 20
    - modulus: 35791291
    - candidate_space_bits: 54.123154395903065
    - target_space_bits: 88.24509990546349
    - expected_solutions: -34.121945509560426
    - sampling_2exp: 88.24509990546349
    - dp_n_times_targets_2exp: 94.24509990546349
    - schroeppel_shamir_2exp: 32.0
    - hj_2010_2exp: 21.568
    - wagner_generalized_2exp: 16.0
    - grover_on_candidates_2exp: 27.061577197951532
    - grover_on_all_subsets_2exp: 32.0
    - shor: n/a - no DLP/lattice in the security path
    - lll_density_n_over_logmod: 2.550501397471857
