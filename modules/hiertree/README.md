# hiertree

**A forest made of rows that name their parents.** A database table with a reference to itself (a chart of accounts,
categories, departments) in, and out the rows depth first, every branch one range of them.

- **Model after:** the bound mode of tree grids (a key field and a parent field) and the interval numbering of nested sets.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant. **Deps:** none.
- **Status: in development** (a new module; its first consumer is a desktop application with trees in its grids).

## Use

```zig
const hiertree = @import("hiertree");

const links = try hiertree.link(gpa, keys, parent_keys); // or links by place: .to(i), .none, .missing
defer gpa.free(links);
var f = try hiertree.build(gpa, links);
defer f.deinit(gpa);

for (f.order) |row| print(f.depths[row], names[row]); // a chart of accounts, indented
for (f.branch(row)) |x| sum += amounts[x];            // the row with all under it
if (!f.mayMove(row, new_parent)) return error.Cycle;
```

- Siblings stand in the order of the rows given: rows sorted by a name are sorted inside every level.
- No row is lost. One whose parent is not among the rows is a root of the kind `.orphan`; of rows that are each other's
  ancestors the first is a root of the kind `.looped` and the others stand under it.
- `shown` gives the lines of a tree with some nodes closed, `tops` the chosen rows that are under no other chosen one,
  `prevSibling`, `nextSibling` and `ancestor` what indenting and outdenting need.
- `commonAncestor(a, b)` is the deepest row above both (null for rows in different trees: a root, an orphan and the cut
  row of a loop each begin their own), `path(out, a, b)` the rows from `a` up to it and down to `b`, `distance(a, b)` the steps.
- After a change build it again: it is linear, and without recursion however deep the tree is.

Who writes the parents to a database still has to check there that no loop comes of two people's moves at once; `mayMove` knows
only the rows it was given.

## Verify

```
scripts/modtest hiertree
HIERTREE_FUZZ=1000000 scripts/modtest hiertree
```

Provenance: original work of the zig-libs authors (MIT). No code was ported.
