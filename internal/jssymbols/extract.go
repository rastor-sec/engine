package jssymbols

import "strings"

// Kind is a token kind.
type Kind int

// Token kinds.
const (
	Ident Kind = iota
	String
	Template
	Number
	Punct
)

// Token is a lexical token. String tokens carry the unquoted literal.
type Token struct {
	Kind Kind
	Text string
}

// tokenize splits JavaScript/TypeScript source into the tokens the extractor
// needs. Comments and template literals are skipped as content; strings are
// consumed as single tokens so that text such as "require('x')" inside a string
// is never interpreted as code.
func tokenize(src []byte) []Token {
	out := make([]Token, 0, len(src)/4)
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i += 2
		case c == '\'' || c == '"':
			quote := c
			start := i + 1
			i++
			for i < len(src) && src[i] != quote {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				}
				i++
			}
			end := i
			if i < len(src) {
				i++
			}
			if end > start {
				out = append(out, Token{Kind: String, Text: string(src[start:end])})
			} else {
				out = append(out, Token{Kind: String, Text: ""})
			}
		case c == '`':
			start := i
			i++
			depth := 0
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				if src[i] == '`' && depth == 0 {
					i++
					break
				}
				if src[i] == '$' && i+1 < len(src) && src[i+1] == '{' {
					depth++
					i += 2
					continue
				}
				if src[i] == '}' && depth > 0 {
					depth--
					i++
					continue
				}
				i++
			}
			out = append(out, Token{Kind: Template, Text: string(src[start:i])})
		case isIdentStart(c):
			start := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			out = append(out, Token{Kind: Ident, Text: string(src[start:i])})
		case c >= '0' && c <= '9':
			start := i
			for i < len(src) && (isIdentPart(src[i]) || src[i] == '.') {
				i++
			}
			out = append(out, Token{Kind: Number, Text: string(src[start:i])})
		default:
			out = append(out, Token{Kind: Punct, Text: string(c)})
			i++
		}
	}
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

// localImport links a local identifier to its package and exported symbol.
type localImport struct {
	pkg    string
	symbol string // "*" for namespace imports
}

// analyzeFile extracts the usage of one file.
func analyzeFile(tokens []Token) map[string]*Usage {
	usages := map[string]*Usage{}
	locals := map[string]localImport{} // named/default imports
	namespaces := map[string]string{}  // namespace imports (obj.member)

	mark := func(pkg string) *Usage {
		usage, ok := usages[pkg]
		if !ok {
			usage = &Usage{Symbols: map[string]bool{}}
			usages[pkg] = usage
		}
		usage.Imported = true
		return usage
	}
	markSymbol := func(pkg, symbol string) {
		if pkg == "" || symbol == "" {
			return
		}
		mark(pkg).Symbols[symbol] = true
	}

	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if token.Kind != Ident {
			continue
		}
		switch token.Text {
		case "import":
			i = parseImport(tokens, i, mark, markSymbol, locals, namespaces)
		case "require":
			i = parseRequire(tokens, i, mark, markSymbol, locals, namespaces)
		case "export":
			i = parseReExport(tokens, i, mark)
		}
	}

	// Member aliases: `const t = _.template` followed by `t(...)` is a real
	// call of the affected symbol. Merely extracting the function is not
	// evidence until the alias is invoked.
	for i := 0; i+5 < len(tokens); i++ {
		if !isDeclaration(tokens, i) || tokens[i+1].Kind != Ident ||
			tokens[i+2].Text != "=" || tokens[i+3].Kind != Ident || tokens[i+4].Text != "." ||
			tokens[i+5].Kind != Ident {
			continue
		}
		alias := tokens[i+1].Text
		base := tokens[i+3].Text
		member := tokens[i+5].Text
		if pkg, ok := namespaces[base]; ok {
			locals[alias] = localImport{pkg: pkg, symbol: member}
		} else if local, ok := locals[base]; ok && local.symbol == "default" {
			locals[alias] = localImport{pkg: local.pkg, symbol: member}
		}
	}

	// Namespace aliases: `const t = _` followed by `t.template()`.
	for i := 0; i+3 < len(tokens); i++ {
		if !isDeclaration(tokens, i) || tokens[i+1].Kind != Ident ||
			tokens[i+2].Text != "=" || tokens[i+3].Kind != Ident {
			continue
		}
		if i+4 < len(tokens) && tokens[i+4].Text == "." {
			continue
		}
		alias := tokens[i+1].Text
		base := tokens[i+3].Text
		if pkg, ok := namespaces[base]; ok {
			namespaces[alias] = pkg
		} else if local, ok := locals[base]; ok && local.symbol == "default" {
			namespaces[alias] = local.pkg
		}
	}

	// Call sites: localName(...) uses the imported symbol; ns.member(...) uses a
	// namespace member. Member references without a call (for example
	// `const fn = _.template`) are not symbol evidence: importing and even
	// referencing a function does not prove it runs.
	for i := 0; i < len(tokens); i++ {
		if tokens[i].Kind != Ident {
			continue
		}
		name := tokens[i].Text
		if i+1 < len(tokens) && tokens[i+1].Text == "(" {
			if local, ok := locals[name]; ok && local.symbol != "" {
				markSymbol(local.pkg, local.symbol)
			}
			continue
		}
		// Member call: name.member(...), name?.member(...) and name.member?.(...).
		j := i + 1
		if j < len(tokens) && tokens[j].Text == "?" {
			j++
		}
		if j+1 >= len(tokens) || tokens[j].Text != "." || tokens[j+1].Kind != Ident {
			continue
		}
		member := tokens[j+1].Text
		k := j + 2
		if k < len(tokens) && tokens[k].Text == "?" {
			k++
		}
		if k >= len(tokens) || tokens[k].Text != "(" {
			continue
		}
		if pkg, ok := namespaces[name]; ok {
			markSymbol(pkg, member)
		}
		if local, ok := locals[name]; ok && local.symbol == "default" {
			markSymbol(local.pkg, member)
		}
	}
	return usages
}

// parseImport handles import statements and dynamic imports. It returns the
// index of the last consumed token.
func parseImport(
	tokens []Token,
	index int,
	mark func(string) *Usage,
	markSymbol func(string, string),
	locals map[string]localImport,
	namespaces map[string]string,
) int {
	j := index + 1
	if j >= len(tokens) {
		return index
	}
	// import.meta is a property access, not a module import.
	if tokens[j].Text == "." {
		return j
	}
	// Dynamic import: import('pkg') — the returned namespace can access any
	// export at runtime, so the package is marked dynamic.
	if tokens[j].Text == "(" {
		if j+1 < len(tokens) && tokens[j+1].Kind == String {
			if pkg := normalizePackage(tokens[j+1].Text); pkg != "" {
				mark(pkg).Dynamic = true
			}
		}
		return j
	}
	// Side-effect import: import 'pkg'.
	if tokens[j].Kind == String {
		if pkg := normalizePackage(tokens[j].Text); pkg != "" {
			mark(pkg)
		}
		return j
	}
	typeOnly := false
	if tokens[j].Text == "type" {
		typeOnly = true
		j++
	}
	// Find the module specifier: from 'pkg'.
	spec := ""
	end := len(tokens) - 1
	for k := j; k < len(tokens) && k < j+400; k++ {
		if tokens[k].Text == "from" && k+1 < len(tokens) && tokens[k+1].Kind == String {
			spec = tokens[k+1].Text
			end = k + 1
			break
		}
		if tokens[k].Text == ";" || tokens[k].Text == "(" {
			end = k
			break
		}
	}
	pkg := normalizePackage(spec)
	if pkg == "" {
		return end
	}
	if typeOnly {
		// Type-only imports are erased at runtime: they are not usage.
		return end
	}
	mark(pkg)

	// Collect bindings between the import keyword and "from".
	p := j
	// Default import: first identifier that is neither "{" nor "*".
	if p < len(tokens) && tokens[p].Kind == Ident && tokens[p].Text != "{" && tokens[p].Text != "*" {
		locals[tokens[p].Text] = localImport{pkg: pkg, symbol: "default"}
		p++
		if p < len(tokens) && tokens[p].Text == "," {
			p++
		}
	}
	// Namespace import: * as ns.
	if p+2 < len(tokens) && tokens[p].Text == "*" && tokens[p+1].Text == "as" && tokens[p+2].Kind == Ident {
		namespaces[tokens[p+2].Text] = pkg
		return end
	}
	// Named imports: { a, b as c, type X }.
	if p < len(tokens) && tokens[p].Text == "{" {
		p++
		for p < len(tokens) && tokens[p].Text != "}" {
			if tokens[p].Text == "," || tokens[p].Text == "type" {
				p++
				continue
			}
			if tokens[p].Kind == Ident {
				symbol := tokens[p].Text
				p++
				if p+1 < len(tokens) && tokens[p].Text == "as" && tokens[p+1].Kind == Ident {
					locals[tokens[p+1].Text] = localImport{pkg: pkg, symbol: symbol}
					p += 2
					continue
				}
				locals[symbol] = localImport{pkg: pkg, symbol: symbol}
			} else {
				p++
			}
		}
	}
	return end
}

// parseRequire handles require() forms:
//
//	const { a, b: c } = require('pkg')   -> named symbols
//	const ns = require('pkg')            -> namespace
//	const member = require('pkg').member -> member symbol
//	require('pkg')                       -> usage only
func parseRequire(
	tokens []Token,
	index int,
	mark func(string) *Usage,
	markSymbol func(string, string),
	locals map[string]localImport,
	namespaces map[string]string,
) int {
	if index+2 >= len(tokens) || tokens[index+1].Text != "(" || tokens[index+2].Kind != String {
		return index
	}
	pkg := normalizePackage(tokens[index+2].Text)
	if pkg == "" {
		return index
	}
	mark(pkg)
	end := index + 3

	// Member chain: require('pkg').member. Only a direct call is symbol
	// evidence; an assignment becomes an alias that is resolved if called.
	if end+1 < len(tokens) && tokens[end].Text == ")" && tokens[end+1].Text == "." && end+2 < len(tokens) && tokens[end+2].Kind == Ident {
		member := tokens[end+2].Text
		if end+3 < len(tokens) && tokens[end+3].Text == "(" {
			markSymbol(pkg, member)
		} else if index >= 3 && tokens[index-1].Text == "=" && tokens[index-2].Kind == Ident && isDeclaration(tokens, index-3) {
			locals[tokens[index-2].Text] = localImport{pkg: pkg, symbol: member}
		}
		return end + 2
	}

	// Assignment patterns: `const|let|var <binding> = require('pkg')`.
	if index < 2 || tokens[index-1].Text != "=" {
		return end
	}
	bindingEnd := index - 2
	if bindingEnd < 0 {
		return end
	}
	switch {
	case tokens[bindingEnd].Text == "}":
		// Destructuring: find the matching opening brace.
		open := matchingOpen(tokens, bindingEnd, "}", "{")
		if open < 0 {
			return end
		}
		if !isDeclaration(tokens, open-1) {
			return end
		}
		for k := open + 1; k < bindingEnd; k++ {
			if tokens[k].Text == "," || tokens[k].Text == "type" || tokens[k].Kind != Ident {
				continue
			}
			symbol := tokens[k].Text
			local := symbol
			if k+2 < bindingEnd && tokens[k+1].Text == ":" && tokens[k+2].Kind == Ident {
				local = tokens[k+2].Text
				k += 2
			}
			locals[local] = localImport{pkg: pkg, symbol: symbol}
		}
	case tokens[bindingEnd].Kind == Ident:
		if !isDeclaration(tokens, bindingEnd-1) {
			return end
		}
		namespaces[tokens[bindingEnd].Text] = pkg
	}
	return end
}

// matchingOpen finds the opening token matching a closing brace/bracket by
// scanning backwards with depth tracking.
func matchingOpen(tokens []Token, closeIndex int, close, open string) int {
	depth := 0
	for k := closeIndex; k >= 0; k-- {
		switch tokens[k].Text {
		case close:
			depth++
		case open:
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

// isDeclaration reports whether the token is const, let or var.
func isDeclaration(tokens []Token, index int) bool {
	if index < 0 || index >= len(tokens) {
		return false
	}
	switch tokens[index].Text {
	case "const", "let", "var":
		return true
	}
	return false
}

// parseReExport handles `export { a } from 'pkg'` and `export * from 'pkg'`.
// A re-export proves the package is imported, but not that the vulnerable
// symbol is ever called by this project.
func parseReExport(tokens []Token, index int, mark func(string) *Usage) int {
	end := index
	spec := ""
	for k := index + 1; k < len(tokens) && k < index+400; k++ {
		if tokens[k].Text == "from" && k+1 < len(tokens) && tokens[k+1].Kind == String {
			spec = tokens[k+1].Text
			end = k + 1
			break
		}
		if tokens[k].Text == ";" {
			end = k
			break
		}
	}
	if pkg := normalizePackage(spec); pkg != "" {
		mark(pkg)
	}
	return end
}

// normalizePackage reduces an import specifier to its package name.
// Relative and absolute paths are ignored.
func normalizePackage(spec string) string {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "~") || strings.HasPrefix(spec, "#") ||
		strings.HasPrefix(spec, "node:") || strings.HasPrefix(spec, "@/") {
		return ""
	}
	if strings.HasPrefix(spec, "@") {
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return spec
	}
	if idx := strings.Index(spec, "/"); idx > 0 {
		return spec[:idx]
	}
	return spec
}
