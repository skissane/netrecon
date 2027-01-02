"""Groups OIDs into the scalars and table columns they're instances of.

The OID table names most of them. For the rest, the layout of SNMP tables
gives the split away: a table entry's columns share the same row indices, so
under an entry node, each child's set of suffixes is mostly the same.
"""

from collections import defaultdict
from collections.abc import Iterable, Sequence

from netrecon.snmp.ber import Oid
from netrecon.snmp.oids import OidTable

# How much of each child's suffixes, on average, must be among the largest
# child's for a node to count as a table entry. Columns of a sparse table still
# score near 1, while sibling tables or groups with their own indices score near 0.
ENTRY_OVERLAP = 0.8


def column_of(oid: Oid, table: OidTable) -> Oid | None:
    """The scalar or column the table says ``oid`` is an instance of, or None."""
    info = table.object_for(oid)
    return info.oid if info is not None else None


def group(oids: Iterable[Oid], table: OidTable) -> dict[Oid, list[Oid]]:
    """Each scalar or column and its instances, inferring the ones the table doesn't know."""
    columns: dict[Oid, list[Oid]] = defaultdict(list)
    unknown = []
    for oid in oids:
        column = column_of(oid, table)
        if column is None:
            unknown.append(oid)
        else:
            columns[column].append(oid)
    for oid, column in infer_columns(unknown).items():
        columns[column].append(oid)
    return dict(sorted(columns.items()))


def infer_columns(oids: Sequence[Oid]) -> dict[Oid, Oid]:
    """The column or scalar each OID probably belongs to, with no MIB to go by.

    A scalar is a leaf whose parent has only it, with the arc 0. Otherwise the
    shallowest node whose children look like an entry's columns splits the OID
    into column and index. Failing that, the last arc is taken as the index."""
    children: dict[Oid, set[int]] = defaultdict(set)
    for oid in oids:
        children[oid[:-1]].add(oid[-1])
    entries = _entry_nodes(oids)
    result = {}
    for oid in oids:
        parent = oid[:-1]
        if oid[-1] == 0 and children[parent] == {0}:
            result[oid] = parent
            continue
        entry = next((oid[:length] for length in range(1, len(oid) - 1) if oid[:length] in entries), None)
        result[oid] = oid[: len(entry) + 1] if entry is not None else parent
    return result


def _entry_nodes(oids: Sequence[Oid]) -> set[Oid]:
    """Nodes with at least two children whose sets of suffixes mostly match."""
    suffixes: dict[Oid, dict[int, set[Oid]]] = defaultdict(lambda: defaultdict(set))
    for oid in oids:
        # A suffix must be non-empty, so the child can't be the last arc.
        for length in range(1, len(oid) - 1):
            suffixes[oid[:length]][oid[length]].add(oid[length + 1 :])
    entries = set()
    for node, by_child in suffixes.items():
        if len(by_child) < 2:
            continue
        largest = max(by_child.values(), key=len)
        overlap = sum(len(s & largest) / len(s) for s in by_child.values()) / len(by_child)
        if overlap >= ENTRY_OVERLAP:
            entries.add(node)
    return entries
