from collections.abc import Sequence

from netrecon.snmp import columns
from netrecon.snmp.ber import Oid
from netrecon.snmp.oids import OidInfo, OidTable

VENDOR = (1, 3, 6, 1, 4, 1, 64999)


def rows(entry: Oid, cols: Sequence[int], indices: Sequence[Oid]) -> list[Oid]:
    return [(*entry, col, *index) for col in cols for index in indices]


def test_scalars() -> None:
    oids = [(*VENDOR, 1, 1, 0), (*VENDOR, 1, 2, 0), (*VENDOR, 2, 0)]
    assert columns.infer_columns(oids) == {oid: oid[:-1] for oid in oids}


def test_table_with_single_arc_index() -> None:
    entry = (*VENDOR, 3, 1)
    oids = rows(entry, [1, 2, 3], [(1,), (2,), (7,)])
    assert set(columns.infer_columns(oids).values()) == {(*entry, 1), (*entry, 2), (*entry, 3)}


def test_table_with_multi_arc_index_and_sparse_column() -> None:
    entry = (*VENDOR, 4, 1)
    addresses = [(192, 0, 2, 1), (192, 0, 2, 9), (198, 51, 100, 7)]
    oids = rows(entry, [1, 2], addresses) + rows(entry, [3], addresses[:2])
    inferred = columns.infer_columns(oids)
    assert inferred[(*entry, 1, 192, 0, 2, 9)] == (*entry, 1)
    assert inferred[(*entry, 3, 192, 0, 2, 1)] == (*entry, 3)
    assert set(inferred.values()) == {(*entry, 1), (*entry, 2), (*entry, 3)}


def test_a_table_with_one_column_falls_back_to_the_last_arc() -> None:
    oids = [(*VENDOR, 5, 1, 1, index) for index in (1, 2, 3)]
    assert set(columns.infer_columns(oids).values()) == {(*VENDOR, 5, 1, 1)}


def test_a_scalar_next_to_a_table_isnt_a_column() -> None:
    entry = (*VENDOR, 6, 2, 1)
    oids = [(*VENDOR, 6, 1, 0), *rows(entry, [1, 2], [(1,), (2,)])]
    inferred = columns.infer_columns(oids)
    assert inferred[(*VENDOR, 6, 1, 0)] == (*VENDOR, 6, 1)
    assert inferred[(*entry, 2, 1)] == (*entry, 2)


def test_group_uses_the_table_then_infers() -> None:
    column = (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)
    table = OidTable({column: OidInfo(column, "ifDescr", "column")})
    entry = (*VENDOR, 3, 1)
    unknown = rows(entry, [1, 2], [(1,), (2,)])
    grouped = columns.group([(*column, 1), (*column, 2), *unknown], table)
    assert grouped == {
        column: [(*column, 1), (*column, 2)],
        (*entry, 1): [(*entry, 1, 1), (*entry, 1, 2)],
        (*entry, 2): [(*entry, 2, 1), (*entry, 2, 2)],
    }
