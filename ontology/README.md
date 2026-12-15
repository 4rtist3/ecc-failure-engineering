# ontology/

Ontology thiết kế của hệ thống (Proposal 7.7): thực thể, quan hệ có kiểu và ràng buộc.
Dùng YAML để teammate và test đọc được; không bắt buộc kho RDF.

- `system.yaml` — entities / relations / constraints; ID ổn định (User, Wallet, SwapOrder, …).
- Kiểm tra: `uv run pytest -q lab/tests/test_ontology.py` (đủ entity/relation/constraint, ID không trùng).

Ràng buộc C01–C04 ánh xạ tới control SEC-L01 (nonce/domain), SEC-C01 (TLS + point validation),
SEC-S01 (secret mount + DB role), SEC-E01 (manifest + hash + tách ground truth).
