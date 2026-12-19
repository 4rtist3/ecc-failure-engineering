"""Wording shared by the artifacts of one corpus directory.

D8 is written by two generators (`lab/track_e/ctf_corpus.py` and `lab/corpus/d8_low_entropy.py`), so the
`ground_truth` field is defined once here: one directory must not carry two spellings of the same claim,
and the claim must be the true one — the key material is withheld, the generation seeds are NOT (they
are literals in the generator, which is what makes every instance regenerable from source).
"""

D8_GROUND_TRUTH = (
    "withheld (the private key and the nonces are never published); the generation seeds are committed "
    "in {module}, so these lab keys are regenerable from source - verify a claimed key by dG == Q"
)
