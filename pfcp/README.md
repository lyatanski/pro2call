# pfcp

PFCP codec — 3GPP TS 29.244 (V19.6.0): the protocol between a control
plane function (SGW-C, PGW-C, TDF-C, SMF, MB-SMF) and a user plane
function (SGW-U, PGW-U, TDF-U, UPF, MB-UPF) on Sxa, Sxb, Sxc, N4 and N4mb.

Decode is zero-copy: an iterator yields views into the caller's buffer.
Encode writes directly into a caller-supplied buffer; no allocation.

## Layers

1. **header + IE codec** (`pfcp.h`, hand-written): the node (8 B) and
   session (16 B, with SEID) headers, message priority, Follow On
   bundling, the IE iterator/writer, grouped IEs (begin/end backfill)
   and vendor-specific IEs (Enterprise ID). The IE layer is the generic
   TLV codec from `task/inc/tlv.h` bound to `TLV_PROF_PFCP`.
2. **typed messages** (`pfcp_msg.h`, generated): one struct and an
   encode/decode pair per message, the message-type and IE-type enums
   (Table 7.3-1, Table 8.1.2-1), and mandatory-IE validation.

```c
#include "pfcp.h"      /* header + IE codec */
#include "pfcp_msg.h"  /* typed messages, PFCP_MT_* / PFCP_IE_* */
```

## The generated message layer

[`gen/`](gen) reads the message grammars from the pinned spec document
(`gen/29244-j60.docx`) through the shared [`gen/spec3gpp`](../gen/spec3gpp)
package, the same way `gtp/gen` does, and renders `gen/templates/`.
The output exists only in the build tree, so a build needs Go.

```sh
cd gen && go run . -out /tmp/pfcp          # from the checked-in spec
cd gen && go run . -fetch -release <ver>   # retarget a release, e.g. j60
```

What the generated structs look like:

- **Every IE is an opaque `pfcp_view_t`** over its wire value, grouped
  IEs included. Walk a grouped one with `pfcp_view_iter()`:

  ```c
  pfcp_ie_iter_t it;
  pfcp_view_iter(&it, req.create_pdr[i]);
  pfcp_ie_view_t ie;
  while (pfcp_ie_iter_next(&it, &ie))
      if (ie.type == PFCP_IE_PDR_ID) { /* ... */ }
  ```

- **Repeatable IEs are arrays** with a count (`create_pdr[]`,
  `n_create_pdr`), sized by `PFCP_MSG_MAX_REPEAT` (default 16). Decoding
  more occurrences returns `PFCP_E_TOO_MANY`. A row is repeatable when
  the spec says *"Several IEs with the same IE type may be present"*.
  Grammar rows that share one IE type (the five FQ-CSIDs in a Session
  Establishment Request) are also merged into one array, because PFCP
  has no instance field to tell them apart on the wire. The field comment
  lists the original rows.
- **Mandatory (M) is enforced** on encode and decode, but only for rows
  that apply on every reference point the message applies on. A row that
  is M on N4mb only (*MBS Session N4mb Control Information*) is treated as
  conditional, and the field comment shows its applicability
  (`[N4mb]`).
- Node messages (types 1–17) have no `seid`/`mp`/`priority` fields;
  session messages (50–57) do. Every struct has `sequence` and `fo`.
- `*_decode` returns the bytes consumed (`length + 4`), so bundled
  messages are decoded by advancing through the buffer.

### Spec quirks the generator handles

- Table 7.3-1 misspells message 17 as *"Session Set Modifcation
  Response"*. The grammar table's title is matched by edit distance and
  its spelling wins (`PFCP_MT_SESSION_SET_MODIFICATION_RESPONSE`).
- Grammar names that differ from the IE registry are resolved from the
  spec itself: through the grouped IE's defining-table caption
  (*"Redundant Transmission Detection Parameters"* is IE 255), the
  `/`-parts of a name (*"DNN"* is *APN/DNN*), and the enclosing message
  when the registry has one IE per message (the three *Usage Report*
  and *TSC Management Information* IEs).
- §8.2.135's figure prints the CP PFCP Entity IP Address type as 135;
  the generator uses the registry (Table 8.1.2-1), which says 185.

Not generated yet: typed structs for grouped IEs (Create PDR, PDI,
Create FAR, …) — those are views, walked with `pfcp_view_iter()` or
searched with `pfcp_group_find()`.

## Typed IE values

`pfcp_ie.h` (hand-written) decodes and encodes the values a user plane
function works with: Node ID, F-SEID, F-TEID (CHOOSE / CHOOSE ID), UE IP
Address, Outer Header Creation, SDF Filter, Apply Action, the interface
and Cause values, plus integer shortcuts. `pfcp_dec_*` takes one IE's
value view and fills a struct; `pfcp_put_*` writes the whole IE.

```c
pfcp_fteid_t f;
if (pfcp_dec_fteid(pdi_fteid, &f) == PFCP_OK && f.ch)
    /* the UP function allocates; f.chid / f.choose_id share it */;
```

## Lua

The `pfcp` Lua module (`bindings/swig/pfcp.i`, target `pfcp_lua`) wraps
both layers for scripts: `pfcp.parse()` and a fluent `pfcp.Builder`,
value-type IEs with on-demand `:group()`/`:child()`, the typed values
above with literal addresses, and every `PFCP_*` constant with the
prefix stripped (`pfcp.IE_CREATE_PDR`). See
[`bindings/test/test_pfcp_bindings.lua`](../bindings/test/test_pfcp_bindings.lua).
