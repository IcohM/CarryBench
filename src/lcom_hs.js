#!/usr/bin/env node
/* Compute Henderson-Sellers normalized LCOM on frozen Stage1 source artifacts. */

const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const DEFAULT_RUNTIME = path.join(ROOT, "vendor", "tree-sitter-wasm");
const CORE_DIR = process.env.TREE_SITTER_CORE_DIR || DEFAULT_RUNTIME;
const LANG_DIR = process.env.TREE_SITTER_LANG_DIR || DEFAULT_RUNTIME;

const LANG_WASM = {
  python: "tree-sitter-python.wasm", go: "tree-sitter-go.wasm", rust: "tree-sitter-rust.wasm",
  cpp: "tree-sitter-cpp.wasm",
};

function die(message) { throw new Error(message); }
function readJson(file) { return JSON.parse(fs.readFileSync(file, "utf8")); }
function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n");
}
function text(node) { return node ? node.text : ""; }
function namedChildren(node) { return node ? node.namedChildren : []; }
function childOf(node, type) { return namedChildren(node).find((c) => c.type === type); }
function descendants(node, predicate, stop = new Set()) {
  const out = [];
  function visit(n) {
    if (!n || stop.has(n.type)) return;
    if (predicate(n)) out.push(n);
    for (const c of namedChildren(n)) visit(c);
  }
  visit(node);
  return out;
}
function firstDescendant(node, predicate) { return descendants(node, predicate)[0]; }
function hasNamed(node, type) { return Boolean(firstDescendant(node, (n) => n.type === type)); }
function identifierText(node) {
  const n = firstDescendant(node, (x) => /^(identifier|field_identifier|type_identifier|namespace_identifier)$/.test(x.type));
  return n ? n.text : "";
}
function nodeLine(node) { return node.startPosition.row + 1; }

function lcomHs(methods, fields) {
  const m = methods.length, a = fields.size;
  if (m < 2 || a < 1) return null;
  let total = 0;
  for (const field of fields) total += methods.reduce((n, method) => n + (method.fields.has(field) ? 1 : 0), 0);
  return (m - total / a) / (m - 1);
}
function unitRecord(language, name, file, line, methods, fields) {
  // LCOM_HS uses the instance attributes represented in the access matrix.
  // Declared-but-never-accessed fields have no matrix column and are omitted.
  const activeFields = new Set([...fields].filter((field) => methods.some((method) => method.fields.has(field))));
  const value = lcomHs(methods, activeFields);
  return {
    language, unit: name, file: file.path, line,
    method_count: methods.length, attribute_count: activeFields.size,
    attribute_method_counts: Object.fromEntries([...activeFields].sort().map((f) => [f, methods.filter((m) => m.fields.has(f)).length])),
    lcom_hs: value,
    eligible: value !== null,
    methods: methods.map((m) => ({ name: m.name, line: m.line, accessed_attributes: [...m.fields].sort() })),
  };
}

function pythonUnits(tree, file) {
  const units = [];
  for (const cls of descendants(tree.rootNode, (n) => n.type === "class_definition")) {
    const body = childOf(cls, "block"); if (!body) continue;
    const definitions = namedChildren(body).filter((n) => n.type === "function_definition" || n.type === "decorated_definition");
    const parsedMethods = definitions.map((fn) => {
      const actual = fn.type === "decorated_definition" ? childOf(fn, "function_definition") : fn;
      const decorators = fn.type === "decorated_definition" ? namedChildren(fn).filter((n) => n.type === "decorator").map(text).join(" ") : "";
      const name = actual && text(childOf(actual, "identifier"));
      const params = actual && childOf(actual, "parameters");
      let receiver = "";
      for (const param of namedChildren(params)) {
        if (/^(list_splat|dictionary_splat)$/.test(param.type)) break;
        if (param.type === "identifier") { receiver = param.text; break; }
        if (/^(typed_parameter|default_parameter|typed_default_parameter)$/.test(param.type)) {
          receiver = identifierText(param); break;
        }
      }
      return { actual, decorators, name, receiver };
    });
    const methodNames = new Set(parsedMethods
      .filter((method) => method.name && method.receiver && !/@(?:staticmethod|classmethod)\b/.test(method.decorators))
      .map((method) => method.name));
    const methods = [];
    const allFields = new Set();
    for (const { actual, decorators, name, receiver } of parsedMethods) {
      if (!actual || !name || !receiver || /@(?:staticmethod|classmethod)\b/.test(decorators)) continue;
      const fields = new Set();
      for (const attr of descendants(actual, (n) => n.type === "attribute")) {
        const object = attr.namedChildren[0], attribute = attr.namedChildren[1];
        if (object && attribute && text(object) === receiver && !methodNames.has(text(attribute))) {
          fields.add(text(attribute)); allFields.add(text(attribute));
        }
      }
      methods.push({ name, line: nodeLine(actual), fields });
    }
    units.push(unitRecord("python", text(childOf(cls, "identifier")) || "<anonymous>", file, nodeLine(cls), methods, allFields));
  }
  return units;
}

function goPackageName(tree) {
  const clause = firstDescendant(tree.rootNode, (n) => n.type === "package_clause");
  return clause ? identifierText(clause) : "";
}
function goUnitKey(file, packageName, typeName) {
  return `${path.posix.dirname(file.path)}\u0000${packageName}\u0000${typeName}`;
}
function goUnits(parsedFiles) {
  const structs = new Map();
  for (const parsed of parsedFiles) {
    const packageName = goPackageName(parsed.tree);
    for (const spec of descendants(parsed.tree.rootNode, (n) => n.type === "type_spec")) {
      const struct = childOf(spec, "struct_type"); if (!struct) continue;
      const typeName = identifierText(spec) || identifierText(struct); if (!typeName) continue;
      const fields = new Set();
      for (const fd of descendants(struct, (n) => n.type === "field_declaration")) {
        const name = identifierText(fd); if (name) fields.add(name);
      }
      structs.set(goUnitKey(parsed.file, packageName, typeName), {
        typeName, packageName, fields, methods: [], file: parsed.file, line: nodeLine(spec),
      });
    }
  }
  for (const parsed of parsedFiles) {
    const packageName = goPackageName(parsed.tree);
    for (const fn of descendants(parsed.tree.rootNode, (n) => n.type === "method_declaration")) {
      const receiver = childOf(fn, "parameter_list");
      const param = receiver && childOf(receiver, "parameter_declaration"); if (!param) continue;
      const recvName = identifierText(param);
      const recvType = identifierText(param.namedChildren[param.namedChildren.length - 1]);
      const unit = structs.get(goUnitKey(parsed.file, packageName, recvType)); if (!unit) continue;
      const fields = new Set();
      for (const sel of descendants(fn, (n) => n.type === "selector_expression")) {
        const operand = sel.namedChildren[0], field = sel.namedChildren[1];
        if (operand && field && text(operand) === recvName && unit.fields.has(text(field))) fields.add(text(field));
      }
      unit.methods.push({ name: text(childOf(fn, "field_identifier")) || "<method>", line: nodeLine(fn), fields });
    }
  }
  return [...structs.values()].filter((unit) => unit.methods.length).map((unit) =>
    unitRecord("go", unit.typeName, unit.file, unit.line, unit.methods, unit.fields));
}

function rustModulePath(node) {
  const parts = [];
  for (let current = node.parent; current; current = current.parent) {
    if (current.type === "mod_item") {
      const name = identifierText(current);
      if (name) parts.unshift(name);
    }
  }
  return parts;
}
function rustFileModulePath(file) {
  const parts = file.path.replace(/\\/g, "/").split("/");
  const srcIndex = parts.lastIndexOf("src");
  const relative = parts.slice(srcIndex >= 0 ? srcIndex + 1 : 0);
  if (!relative.length) return [];
  const filename = relative.pop().replace(/\.rs$/i, "");
  if (!/^(lib|main|mod)$/.test(filename)) relative.push(filename);
  return relative;
}
function rustScope(parsed, node) {
  return [...rustFileModulePath(parsed.file), ...rustModulePath(node)];
}
function rustImplType(impl) {
  const field = typeof impl.childForFieldName === "function" ? impl.childForFieldName("type") : null;
  const node = field || firstDescendant(impl, (n) => /^(type_identifier|scoped_type_identifier|generic_type)$/.test(n.type));
  if (!node) return null;
  const value = node.text.replace(/\s+/g, "").replace(/<.*>$/, "");
  const ids = descendants(node, (n) => n.type === "type_identifier" || n.type === "identifier");
  const shortName = ids.length ? ids[ids.length - 1].text : value.split("::").pop();
  return shortName ? { qualifiedName: value, shortName } : null;
}
function rustUnits(parsedFiles) {
  const structs = [];
  for (const parsed of parsedFiles) {
    for (const st of descendants(parsed.tree.rootNode, (n) => n.type === "struct_item")) {
      const shortName = identifierText(st); if (!shortName) continue;
      const qualifiedName = [...rustScope(parsed, st), shortName].join("::");
      const fields = new Set();
      for (const fd of descendants(childOf(st, "field_declaration_list"), (n) => n.type === "field_declaration")) {
        const name = identifierText(fd); if (name) fields.add(name);
      }
      structs.push({ qualifiedName, shortName, fields, methods: [], file: parsed.file, line: nodeLine(st) });
    }
  }
  const resolveStruct = (parsed, impl, owner) => {
    const normalizedOwner = owner.qualifiedName.replace(/^(?:crate|self)::/, "");
    const contextual = [...rustScope(parsed, impl), normalizedOwner].filter(Boolean).join("::");
    for (const key of [contextual, normalizedOwner]) {
      const exact = structs.filter((unit) => unit.qualifiedName === key);
      if (exact.length === 1) return exact[0];
    }
    const suffix = structs.filter((unit) => unit.qualifiedName === normalizedOwner || unit.qualifiedName.endsWith(`::${normalizedOwner}`));
    if (suffix.length === 1) return suffix[0];
    const short = structs.filter((unit) => unit.shortName === owner.shortName);
    return short.length === 1 ? short[0] : null;
  };
  for (const parsed of parsedFiles) {
    for (const impl of descendants(parsed.tree.rootNode, (n) => n.type === "impl_item")) {
      const owner = rustImplType(impl); if (!owner) continue;
      const unit = resolveStruct(parsed, impl, owner); if (!unit) continue;
      for (const fn of descendants(impl, (n) => n.type === "function_item")) {
        const params = childOf(fn, "parameters"); if (!params || !hasNamed(params, "self_parameter")) continue;
        const fields = new Set();
        for (const access of descendants(fn, (n) => n.type === "field_expression")) {
          const value = access.namedChildren[0], field = access.namedChildren[1];
          if (value && field && text(value) === "self" && unit.fields.has(text(field))) fields.add(text(field));
        }
        unit.methods.push({ name: text(childOf(fn, "identifier")) || "<method>", line: nodeLine(fn), fields });
      }
    }
  }
  return structs.filter((unit) => unit.methods.length).map((unit) =>
    unitRecord("rust", unit.qualifiedName, unit.file, unit.line, unit.methods, unit.fields));
}

function cppMethodName(fn) {
  const fd = firstDescendant(fn, (n) => n.type === "function_declarator");
  if (!fd) return "";
  const ids = descendants(fd, (n) => /^(identifier|field_identifier|destructor_name|operator_name)$/.test(n.type));
  return ids.length ? ids[ids.length - 1].text : "";
}
function cppDirectName(node) {
  const named = namedChildren(node).find((n) => /^(identifier|type_identifier|namespace_identifier)$/.test(n.type));
  return named ? named.text : "";
}
function cppNamespace(node) {
  const parts = [];
  for (let current = node.parent; current; current = current.parent) {
    if (current.type === "namespace_definition") {
      const name = cppDirectName(current);
      if (name) parts.unshift(name);
    }
  }
  return parts;
}
function cppClassName(cls) {
  const name = cppDirectName(cls) || identifierText(cls);
  if (!name) return "";
  const parents = [];
  for (let current = cls.parent; current; current = current.parent) {
    if (current.type === "class_specifier") {
      const parentName = cppDirectName(current) || identifierText(current);
      if (parentName) parents.unshift(parentName);
    }
  }
  return [...cppNamespace(cls), ...parents, name].join("::");
}
function cppQualifiedMethod(fn) {
  const fd = firstDescendant(fn, (n) => n.type === "function_declarator");
  const qualified = fd && firstDescendant(fd, (n) => n.type === "qualified_identifier");
  if (!qualified) return null;
  const value = qualified.text.replace(/\s+/g, "");
  const split = value.lastIndexOf("::");
  if (split < 1 || split === value.length - 2) return null;
  return { owner: value.slice(0, split), name: value.slice(split + 2) };
}
function cppFieldUsage(fn, fields) {
  const used = new Set();
  for (const fe of descendants(fn, (n) => n.type === "field_expression")) {
    const field = fe.namedChildren[fe.namedChildren.length - 1];
    if (field && fields.has(text(field))) used.add(text(field));
  }
  for (const id of descendants(fn, (n) => n.type === "identifier")) if (fields.has(id.text)) used.add(id.text);
  return used;
}
function cppUnits(parsedFiles) {
  const classes = [];
  for (const parsed of parsedFiles) {
    for (const cls of descendants(parsed.tree.rootNode, (n) => n.type === "class_specifier")) {
      const qualifiedName = cppClassName(cls); const body = childOf(cls, "field_declaration_list");
      if (!qualifiedName || !body) continue;
      const shortName = qualifiedName.split("::").pop();
      const fields = new Set();
      const staticMethods = new Set();
      for (const fd of namedChildren(body).filter((n) => n.type === "field_declaration")) {
        const methodName = cppMethodName(fd);
        if (methodName) {
          if (/\bstatic\b/.test(text(fd))) staticMethods.add(methodName);
          continue;
        }
        if (/\bstatic\b/.test(text(fd))) continue;
        const ids = descendants(fd, (n) => n.type === "field_identifier" || n.type === "identifier");
        if (ids.length) fields.add(ids[ids.length - 1].text);
      }
      const methods = [];
      for (const fn of namedChildren(body).filter((n) => n.type === "function_definition")) {
        if (/\bstatic\b/.test(text(fn).split("{")[0])) continue;
        const methodName = cppMethodName(fn); if (!methodName) continue;
        methods.push({ name: methodName, line: nodeLine(fn), fields: cppFieldUsage(fn, fields) });
      }
      classes.push({
        qualifiedName, shortName, body, fields, methods, staticMethods,
        file: parsed.file, line: nodeLine(cls), tree: parsed.tree,
      });
    }
  }

  const byQualifiedName = new Map();
  const byShortName = new Map();
  for (const cls of classes) {
    if (!byQualifiedName.has(cls.qualifiedName)) byQualifiedName.set(cls.qualifiedName, []);
    byQualifiedName.get(cls.qualifiedName).push(cls);
    if (!byShortName.has(cls.shortName)) byShortName.set(cls.shortName, []);
    byShortName.get(cls.shortName).push(cls);
  }
  const resolveClass = (fn, owner) => {
    const contextual = [...cppNamespace(fn), owner].filter(Boolean).join("::");
    for (const key of [contextual, owner]) {
      const exact = byQualifiedName.get(key) || [];
      if (exact.length === 1) return exact[0];
    }
    const suffix = classes.filter((cls) => cls.qualifiedName === owner || cls.qualifiedName.endsWith(`::${owner}`));
    if (suffix.length === 1) return suffix[0];
    if (!owner.includes("::")) {
      const short = byShortName.get(owner) || [];
      if (short.length === 1) return short[0];
    }
    return null;
  };

  for (const parsed of parsedFiles) {
    for (const fn of descendants(parsed.tree.rootNode, (n) => n.type === "function_definition")) {
      if (classes.some((cls) => cls.tree === parsed.tree && fn.parent === cls.body)) continue;
      const qualified = cppQualifiedMethod(fn); if (!qualified) continue;
      const cls = resolveClass(fn, qualified.owner); if (!cls || cls.staticMethods.has(qualified.name)) continue;
      cls.methods.push({ name: qualified.name, line: nodeLine(fn), fields: cppFieldUsage(fn, cls.fields) });
    }
  }

  return classes.map((cls) => unitRecord("cpp", cls.qualifiedName, cls.file, cls.line, cls.methods, cls.fields));
}

function parseFile(parser, language, filePath) {
  const source = fs.readFileSync(filePath, "utf8");
  parser.setLanguage(language);
  const tree = parser.parse(source);
  return { source, tree };
}

async function main() {
  const args = process.argv.slice(2); const get = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : null; };
  const manifestPath = get("--manifest"), outPath = get("--out");
  if (!manifestPath || !outPath) die("usage: lcom_hs.js --manifest CONFIG --out RAW_OUTPUT");
  const manifest = readJson(manifestPath); const ParserModule = require(path.join(CORE_DIR, "tree-sitter.js"));
  await ParserModule.Parser.init({ locateFile: (name) => path.join(CORE_DIR, name) });
  const parser = new ParserModule.Parser(); const languages = {};
  for (const [lang, wasm] of Object.entries(LANG_WASM)) languages[lang] = await ParserModule.Language.load(path.join(LANG_DIR, wasm));
  const artifacts = [];
  for (const item of manifest.artifacts) {
    const workspace = path.resolve(item.stage1_artifact);
    if (!Array.isArray(item.source_files)) die(`manifest_missing_frozen_source_files: ${item.artifact_id}`);
    const candidates = { included: item.source_files.map((source) => ({ relative_path: source.path, absolute_path: path.join(workspace, source.path), language: source.language })), candidate_count: item.candidate_files, excluded_count: item.excluded_files };
    const files = [], units = [], languageCounts = {}, aggregateParsed = { go: [], rust: [], cpp: [] };
    for (const candidate of candidates.included) {
      const fileMeta = { path: candidate.relative_path, line: 1 };
      const entry = { path: candidate.relative_path, language: candidate.language, parsed: false, parse_error: false, units: 0 };
      if (candidate.language === "c") { entry.status = "not_applicable_language"; files.push(entry); continue; }
      try {
        const parsed = parseFile(parser, languages[candidate.language], candidate.absolute_path); entry.parsed = true; entry.parse_error = parsed.tree.rootNode.hasError;
        if (candidate.language === "go" || candidate.language === "rust" || candidate.language === "cpp") {
          aggregateParsed[candidate.language].push({ tree: parsed.tree, file: fileMeta, entry });
        } else {
          const found = pythonUnits(parsed.tree, fileMeta);
          entry.units = found.length; units.push(...found); languageCounts[candidate.language] = (languageCounts[candidate.language] || 0) + found.length;
          parsed.tree.delete();
        }
        entry.status = "measured";
      } catch (error) { entry.status = "parser_error"; entry.error = String(error.message || error); }
      files.push(entry);
    }
    for (const language of ["go", "rust", "cpp"]) {
      const parsedFiles = aggregateParsed[language]; if (!parsedFiles.length) continue;
      const found = language === "go" ? goUnits(parsedFiles) : language === "rust" ? rustUnits(parsedFiles) : cppUnits(parsedFiles);
      for (const parsed of parsedFiles) parsed.entry.units = found.filter((unit) => unit.file === parsed.file.path).length;
      units.push(...found); languageCounts[language] = found.length;
      for (const parsed of parsedFiles) parsed.tree.delete();
    }
    const eligible = units.filter((u) => u.eligible); const mean = eligible.length ? eligible.reduce((s, u) => s + u.lcom_hs, 0) / eligible.length : null;
    artifacts.push({ artifact_id: item.artifact_id, model: item.model, task_id: item.task_id, stage: "st1", stage1_artifact: item.stage1_artifact, source_scope: "git_candidate_files_minus_tests_and_generated", candidate_files: candidates.candidate_count, excluded_files: candidates.excluded_count, analyzed_files: files.length, parsed_files: files.filter((f) => f.parsed).length, parse_error_files: files.filter((f) => f.parse_error).length, class_like_units: units.length, eligible_units: eligible.length, lcom_hs_mean: mean, applicable: eligible.length > 0, units, files });
  }
  writeJson(outPath, { schema_version: "modularity.lcom_hs.raw.v1", metric: "lcom_hs", formula: "(m - (1/a) * sum(mu_j)) / (m - 1)", higher_is_worse: true, aggregation: "arithmetic_mean_over_eligible_units", artifacts });
}
main().catch((error) => { console.error(error.stack || error); process.exit(1); });
