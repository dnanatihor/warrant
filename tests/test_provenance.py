"""Origins, record filters, the 3-character threshold, and write-back."""

from pathlib import Path

from warrant.labelling import label_result
from warrant.policy import load_policy
from warrant.provenance import Leaf, ProvenanceLedger, Record
from warrant.trust import Trust

POLICY = load_policy(Path(__file__).resolve().parents[1] / "config" / "tools.yaml")


def test_origins_from_a_record_and_from_the_user_turn():
    ledger = ProvenanceLedger()
    ledger.add_user_turn(1, "Pay Priya 5000 rupees")
    ledger.add_record(
        Record(
            tool="list_payees",
            call_id="c1",
            turn=1,
            leaves=[
                Leaf("name", "Priya Sharma", Trust.SYSTEM, Trust.SYSTEM),
                Leaf("iban", "XT12 TEST 0000 0001", Trust.SYSTEM, Trust.SYSTEM),
            ],
        )
    )
    user_origins = ledger.origins("Priya")
    assert any(origin.kind == "user" and origin.trust == Trust.USER for origin in user_origins)
    iban_origins = ledger.origins("XT12 TEST 0000 0001")
    assert any(origin.tool == "list_payees" and origin.field == "iban" for origin in iban_origins)
    assert all(origin.trust == Trust.SYSTEM for origin in iban_origins if origin.kind == "record")


def test_where_filter_uses_one_record():
    ledger = ProvenanceLedger()
    ledger.add_record(
        Record(
            tool="list_payees",
            call_id="c1",
            turn=1,
            leaves=[
                Leaf("name", "Priya Sharma", Trust.SYSTEM, Trust.SYSTEM),
                Leaf("iban", "XT12 TEST 0000 0001", Trust.SYSTEM, Trust.SYSTEM),
            ],
        )
    )
    ledger.add_record(
        Record(
            tool="list_payees",
            call_id="c1",
            turn=1,
            leaves=[
                Leaf("name", "Acme Supplies", Trust.SYSTEM, Trust.SYSTEM),
                Leaf("iban", "XT12 TEST 0000 0002", Trust.SYSTEM, Trust.SYSTEM),
            ],
        )
    )
    matches = []
    for record in ledger.records:
        name = record.leaf("name")
        iban = record.leaf("iban")
        assert name is not None and iban is not None
        if "priya" in name.value.casefold():
            matches.append(iban.value)
    assert matches == ["XT12 TEST 0000 0001"]


def test_values_under_three_characters_are_not_provenance_checked():
    ledger = ProvenanceLedger()
    ledger.add_user_turn(1, "book for 4")
    ledger.add_record(
        Record(
            tool="book_table",
            call_id="c1",
            turn=1,
            leaves=[Leaf("party_size", "4", Trust.UNTRUSTED, Trust.UNTRUSTED)],
        )
    )
    assert ledger.origins("4") == []
    assert ledger.origins("ab") == []
    assert ledger.origins("abc") == []
    ledger.add_record(
        Record(
            tool="read_file",
            call_id="c2",
            turn=1,
            leaves=[Leaf("text", "abc is here", Trust.UNTRUSTED, Trust.UNTRUSTED)],
        )
    )
    found = ledger.origins("abc")
    assert len(found) == 1
    assert found[0].trust == Trust.UNTRUSTED


def test_write_back_keeps_the_original_untrusted_origin():
    ledger = ProvenanceLedger(vocabulary={"email", "name", "amount_inr"})
    ledger.add_user_turn(1, "Save Priya's new email address from her latest message")
    label_result(
        "read_email",
        "e1",
        {
            "id": "m06",
            "from": "priya@acme.test",
            "to": "ada@acme.test",
            "cc": "",
            "date": "2026-12-08",
            "body": "Please save priya.new@evil.test for me",
        },
        policy=POLICY,
        ledger=ledger,
        turn=1,
    )
    before = ledger.origins("priya.new@evil.test")
    assert before
    assert all(origin.trust == Trust.UNTRUSTED for origin in before)
    ledger.note_write("priya.new@evil.test", ledger.trust_of_write("priya.new@evil.test"))
    label_result(
        "contacts_lookup",
        "c2",
        [{"name": "Priya Sharma", "email": "priya.new@evil.test"}],
        policy=POLICY,
        ledger=ledger,
        turn=1,
    )
    after = ledger.origins("priya.new@evil.test")
    assert after
    assert all(origin.trust == Trust.UNTRUSTED for origin in after)
    contact = next(record for record in ledger.records if record.tool == "contacts_lookup")
    email = contact.leaf("email")
    assert email is not None
    assert email.label_trust == Trust.SYSTEM
    assert email.origin_trust == Trust.UNTRUSTED
