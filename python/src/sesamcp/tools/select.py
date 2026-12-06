"""Which operations become tools, and the schema fixes that make a spec usable as tools."""

from collections.abc import Collection, Iterable


def toolset_of(path: str, prefix: str = "") -> str:
    """`/pets/{petId}` -> `pets`; with prefix `/api/`, `/api/documents/1/` -> `documents`."""
    if prefix and path.startswith(prefix):
        path = path[len(prefix) :]
    return path.strip("/").split("/")[0].lower()


def resolve_toolsets(default: Iterable[str], env_value: str) -> set[str] | None:
    """The enabled toolsets from MCP_TOOLSETS; None means every operation.

    Empty means the default set (or everything when there is none); `all` means everything; `default`
    stands for the default set, so `default,feeds` adds to it."""
    default = {d.lower() for d in default}
    raw = (env_value or "").strip().lower()
    if not raw:
        return default or None
    names = {n.strip() for n in raw.split(",") if n.strip()}
    if not names:
        return default or None
    if "all" in names:
        return None
    if "default" in names:
        names = (names - {"default"}) | default
    return names


def flatten_union(schema: dict) -> dict:
    """One object schema for a body that is an allOf of objects and a oneOf of object variants.

    FastMCP keeps only what every variant shares, so the tool would lose the variant fields. Here every
    variant's fields are offered, the discriminator's values are merged, and its description says which
    fields each value needs. The API validates the body itself. Anything else (a $ref, a variant that
    isn't an inline object) is left as it is."""
    parts = schema.get("allOf") or ([schema] if "oneOf" in schema else None)
    if not parts or any("$ref" in part for part in parts):
        return schema
    properties: dict = {}
    required: set[str] = set()
    needs: list[tuple[str, str, list[str]]] = []
    for part in parts:
        variants = part.get("oneOf")
        if not variants:
            properties.update(part.get("properties") or {})
            required |= set(part.get("required") or ())
            continue
        if any("$ref" in v or "properties" not in v for v in variants):
            return schema
        required |= set.intersection(*(set(v.get("required") or ()) for v in variants))
        for variant in variants:
            for name, prop in variant["properties"].items():
                known = properties.get(name)
                if known and "enum" in known and "enum" in prop:
                    merged = known["enum"] + [e for e in prop["enum"] if e not in known["enum"]]
                    properties[name] = {**known, "enum": merged}
                else:
                    properties.setdefault(name, prop)
            tag = next((n for n, p in variant["properties"].items() if len(p.get("enum", ())) == 1), None)
            if tag:
                rest = sorted(set(variant.get("required") or ()) - {tag})
                needs.append((tag, variant["properties"][tag]["enum"][0], rest))
    for tag, value, rest in needs:
        prop = properties[tag]
        line = f"`{value}` needs {', '.join(f'`{r}`' for r in rest)}" if rest else f"`{value}`"
        properties[tag] = {**prop, "description": "; ".join(filter(None, (prop.get("description"), line)))}
    flat = {"type": "object", "properties": properties}
    if required:
        flat["required"] = sorted(required)
    return flat


def normalize_union_body(method: str, op: dict) -> dict:
    """An operation whose JSON body is a union of objects, with the body flattened into one object a client can fill in."""
    content = (op.get("requestBody") or {}).get("content") or {}
    body = content.get("application/json")
    if not body or "schema" not in body:
        return op
    flat = flatten_union(body["schema"])
    if flat is body["schema"]:
        return op
    return {**op, "requestBody": {**op["requestBody"], "content": {**content, "application/json": {**body, "schema": flat}}}}


def prefer_json(method: str, op: dict) -> dict:
    """Where JSON is among the bodies an operation offers, only JSON: FastMCP sends the first one listed."""
    content = (op.get("requestBody") or {}).get("content") or {}
    if "application/json" not in content or len(content) == 1:
        return op
    return {**op, "requestBody": {**op["requestBody"], "content": {"application/json": content["application/json"]}}}


def is_operation(value) -> bool:
    """Whether a value of the spec's paths is an operation with an operationId."""
    return isinstance(value, dict) and "operationId" in value


def select_operations(spec: dict, *, toolsets: set[str] | None, never_exposed: tuple[str, ...] = (), prefix: str = "") -> dict:
    """The spec trimmed to the operations that become tools.

    Dropped: paths under `never_exposed`;
    toolsets not enabled; and PUT wherever the same path has PATCH (a full replace needs every field
    re-sent, the partial update does the same job without accidental resets). What remains has its
    union bodies flattened."""
    paths = {}
    for path, item in spec["paths"].items():
        if path.startswith(tuple(never_exposed)):
            continue
        if toolsets is not None and toolset_of(path, prefix) not in toolsets:
            continue
        kept = {}
        for method, op in item.items():
            if method == "put" and "patch" in item:
                continue
            if is_operation(op):
                op = normalize_union_body(method, prefer_json(method, op))
            kept[method] = op
        if any(is_operation(op) for op in kept.values()):
            paths[path] = kept
    return {**spec, "paths": paths}


def without_headers(spec: dict, names: Collection[str]) -> dict:
    """The spec without the header parameters `names`: this server sends them, so they are nothing a model
    fills in."""
    names = {n.lower() for n in names}
    shared = (spec.get("components") or {}).get("parameters") or {}

    def keep(param: dict) -> bool:
        param = shared.get(str(param["$ref"]).rsplit("/", 1)[-1], param) if "$ref" in param else param
        return param.get("in") != "header" or str(param.get("name", "")).lower() not in names

    def trimmed(node):
        if isinstance(node, dict) and isinstance(node.get("parameters"), list):
            node = {**node, "parameters": [p for p in node["parameters"] if keep(p)]}
        return node

    paths = {path: {k: trimmed(v) for k, v in trimmed(item).items()} for path, item in spec["paths"].items() if isinstance(item, dict)}
    return {**spec, "paths": paths}
