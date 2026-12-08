package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type TypeKind int

const (
	KindStruct TypeKind = iota
	KindInterface
)

type Member struct {
	Visibility string // "+" or "-"
	Name       string
	Signature  string
}

type TypeInfo struct {
	PkgName  string
	Name     string
	Kind     TypeKind
	Fields   []Member
	Methods  []Member
	RefTypes map[string]string // targetTypeName -> relation ("has" | "uses")
}

func main() {
	typesFlag := flag.String("types", "", "Comma-separated list of type names to include (default: all exported)")
	direction := flag.String("direction", "right", "D2 layout direction (right, down, left, up)")
	nested := flag.Bool("nested", true, "Group types into package containers")
	includeUnexported := flag.Bool("unexported", false, "Include unexported types and members")
	compactFlag := flag.String("compact", "", "Comma-separated type names to truncate to only members referencing other included types")
	flag.Parse()

	pkgs := flag.Args()
	if len(pkgs) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: go run go-uml-to-d2.go [flags] <pkg1> [pkg2...]")
		os.Exit(1)
	}

	var allowTypes map[string]bool
	if *typesFlag != "" {
		allowTypes = make(map[string]bool)
		for _, t := range strings.Split(*typesFlag, ",") {
			if t = strings.TrimSpace(t); t != "" {
				allowTypes[t] = true
			}
		}
	}

	fset := token.NewFileSet()
	allTypes := make(map[string]*TypeInfo) // key: PkgName.TypeName

	for _, pkgPattern := range pkgs {
		dir, pkgName, err := resolvePackage(pkgPattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error resolving %s: %v\n", pkgPattern, err)
			os.Exit(1)
		}
		parsed, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
			return !strings.HasSuffix(fi.Name(), "_test.go")
		}, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", dir, err)
			os.Exit(1)
		}
		for _, astPkg := range parsed {
			collectTypes(fset, pkgName, astPkg, *includeUnexported, allowTypes, allTypes)
		}
	}

	// Build a lookup from bare type name -> full key(s) for resolving cross-package or same-package edges.
	byBareName := make(map[string][]string)
	for key, ti := range allTypes {
		byBareName[ti.Name] = append(byBareName[ti.Name], key)
	}

	compactTypes := make(map[string]bool)
	if *compactFlag != "" {
		for _, t := range strings.Split(*compactFlag, ",") {
			if t = strings.TrimSpace(t); t != "" {
				compactTypes[t] = true
			}
		}
	}

	emitD2(allTypes, byBareName, compactTypes, *direction, *nested)
}

func resolvePackage(pattern string) (dir, pkgName string, err error) {
	cmd := exec.Command("go", "list", "-f", "{{.Dir}}|{{.Name}}", pattern)
	out, err := cmd.Output()
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("unexpected go list output: %q", string(out))
	}
	return parts[0], parts[1], nil
}

func collectTypes(fset *token.FileSet, pkgName string, astPkg *ast.Package, includeUnexported bool, allowTypes map[string]bool, out map[string]*TypeInfo) {
	ensureType := func(name string, kind TypeKind) *TypeInfo {
		key := pkgName + "." + name
		ti, ok := out[key]
		if !ok {
			ti = &TypeInfo{
				PkgName:  pkgName,
				Name:     name,
				Kind:     kind,
				RefTypes: make(map[string]string),
			}
			out[key] = ti
		}
		return ti
	}

	shouldInclude := func(name string) bool {
		if allowTypes != nil {
			return allowTypes[name] || allowTypes[pkgName+"."+name]
		}
		return includeUnexported || ast.IsExported(name)
	}

	// Pass 1: type declarations
	for _, file := range astPkg.Files {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || !shouldInclude(ts.Name.Name) {
					continue
				}
				switch t := ts.Type.(type) {
				case *ast.InterfaceType:
					ti := ensureType(ts.Name.Name, KindInterface)
					for _, m := range t.Methods.List {
						if len(m.Names) == 0 {
							// Embedded interface
							ref := exprString(fset, m.Type)
							ti.Methods = append(ti.Methods, Member{Visibility: "+", Name: ref, Signature: "embedded"})
							recordRefs(m.Type, "uses", ti.RefTypes)
							continue
						}
						for _, name := range m.Names {
							if !includeUnexported && !ast.IsExported(name.Name) {
								continue
							}
							sig := formatFuncType(fset, m.Type)
							ti.Methods = append(ti.Methods, Member{Visibility: "+", Name: name.Name, Signature: sig})
							recordRefs(m.Type, "uses", ti.RefTypes)
						}
					}
				case *ast.StructType:
					ti := ensureType(ts.Name.Name, KindStruct)
					for _, f := range t.Fields.List {
						typeStr := exprString(fset, f.Type)
						recordRefs(f.Type, "has", ti.RefTypes)
						if len(f.Names) == 0 {
							// Embedded field
							vis := visibility(typeStr)
							if includeUnexported || vis == "+" {
								ti.Fields = append(ti.Fields, Member{Visibility: vis, Name: typeStr, Signature: "embedded"})
							}
							continue
						}
						for _, name := range f.Names {
							vis := visibility(name.Name)
							if !includeUnexported && vis != "+" {
								continue
							}
							ti.Fields = append(ti.Fields, Member{Visibility: vis, Name: name.Name, Signature: typeStr})
						}
					}
				}
			}
		}
	}

	// Pass 2: methods on structs
	for _, file := range astPkg.Files {
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) == 0 {
				continue
			}
			recvName := baseIdent(fd.Recv.List[0].Type)
			if recvName == "" || !shouldInclude(recvName) {
				continue
			}
			vis := visibility(fd.Name.Name)
			if !includeUnexported && vis != "+" {
				continue
			}
			ti := ensureType(recvName, KindStruct)
			sig := formatFuncType(fset, fd.Type)
			ti.Methods = append(ti.Methods, Member{Visibility: vis, Name: fd.Name.Name, Signature: sig})
			recordRefs(fd.Type, "uses", ti.RefTypes)
		}
	}
}

func emitD2(allTypes map[string]*TypeInfo, byBareName map[string][]string, compactTypes map[string]bool, direction string, nested bool) {
	if direction != "" {
		fmt.Printf("direction: %s\n\n", direction)
	}

	// Group by package
	pkgMap := make(map[string][]*TypeInfo)
	var pkgNames []string
	for _, ti := range allTypes {
		if _, ok := pkgMap[ti.PkgName]; !ok {
			pkgNames = append(pkgNames, ti.PkgName)
		}
		pkgMap[ti.PkgName] = append(pkgMap[ti.PkgName], ti)
	}
	sort.Strings(pkgNames)

	nodeID := func(ti *TypeInfo) string {
		if nested {
			return fmt.Sprintf("%s.%s", ti.PkgName, ti.Name)
		}
		return ti.Name
	}

	for _, pkg := range pkgNames {
		types := pkgMap[pkg]
		sort.Slice(types, func(i, j int) bool { return types[i].Name < types[j].Name })

		indent := ""
		if nested {
			fmt.Printf("%s: {\n", pkg)
			indent = "  "
		}
		for _, ti := range types {
			fmt.Printf("%s%s: {\n", indent, ti.Name)
			fmt.Printf("%s  shape: class\n", indent)
			if ti.Kind == KindInterface {
				fmt.Printf("%s  \"<<interface>>\": \"\"\n", indent)
			}
			for _, f := range ti.Fields {
				if compactTypes[ti.Name] && !referencesIncluded(f.Signature, ti.Name, byBareName) {
					continue
				}
				fmt.Printf("%s  %q: %q\n", indent, f.Visibility+f.Name, f.Signature)
			}
			for _, m := range ti.Methods {
				if compactTypes[ti.Name] && !referencesIncluded(m.Signature, ti.Name, byBareName) {
					continue
				}
				fmt.Printf("%s  %q: %q\n", indent, m.Visibility+m.Name+m.Signature, "")
			}
			if compactTypes[ti.Name] {
				fmt.Printf("%s  \"...\": \"\"\n", indent)
			}
			fmt.Printf("%s}\n", indent)
		}
		if nested {
			fmt.Printf("}\n\n")
		} else {
			fmt.Println()
		}
	}

	// Emit edges between included types
	type edge struct{ from, to, label string }
	var edges []edge
	seen := make(map[string]bool)

	for _, ti := range allTypes {
		fromID := nodeID(ti)
		for refName, rel := range ti.RefTypes {
			targets := byBareName[refName]
			for _, targetKey := range targets {
				target := allTypes[targetKey]
				toID := nodeID(target)
				if fromID == toID {
					continue
				}
				k := fromID + "->" + toID
				if seen[k] {
					continue
				}
				seen[k] = true
				edges = append(edges, edge{from: fromID, to: toID, label: rel})
			}
		}
	}

	sort.Slice(edges, func(i, j int) bool {
		if edges[i].from != edges[j].from {
			return edges[i].from < edges[j].from
		}
		return edges[i].to < edges[j].to
	})

	for _, e := range edges {
		fmt.Printf("%s -> %s: %q {\n  style.font-size: 20\n}\n", e.from, e.to, e.label)
	}
}

func visibility(name string) string {
	if ast.IsExported(name) {
		return "+"
	}
	return "-"
}

func exprString(fset *token.FileSet, expr ast.Expr) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, expr)
	return strings.ReplaceAll(buf.String(), "\n", " ")
}

func formatFuncType(fset *token.FileSet, expr ast.Expr) string {
	ft, ok := expr.(*ast.FuncType)
	if !ok {
		return exprString(fset, expr)
	}
	var params []string
	if ft.Params != nil {
		for _, p := range ft.Params.List {
			tStr := exprString(fset, p.Type)
			if len(p.Names) == 0 {
				params = append(params, tStr)
			} else {
				for _, n := range p.Names {
					params = append(params, n.Name+" "+tStr)
				}
			}
		}
	}
	var results []string
	if ft.Results != nil {
		for _, r := range ft.Results.List {
			results = append(results, exprString(fset, r.Type))
		}
	}
	sig := "(" + strings.Join(params, ", ") + ")"
	if len(results) == 1 {
		sig += " " + results[0]
	} else if len(results) > 1 {
		sig += " (" + strings.Join(results, ", ") + ")"
	}
	return sig
}

func baseIdent(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return baseIdent(t.X)
	case *ast.IndexExpr:
		return baseIdent(t.X)
	case *ast.IndexListExpr:
		return baseIdent(t.X)
	}
	return ""
}

func recordRefs(expr ast.Expr, rel string, refs map[string]string) {
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if existing, ok := refs[x.Name]; !ok || (existing == "uses" && rel == "has") {
				refs[x.Name] = rel
			}
		case *ast.SelectorExpr:
			if existing, ok := refs[x.Sel.Name]; !ok || (existing == "uses" && rel == "has") {
				refs[x.Sel.Name] = rel
			}
		}
		return true
	})
}

var _ = filepath.Join

func referencesIncluded(sig, selfName string, byBareName map[string][]string) bool {
	for name := range byBareName {
		if name == selfName {
			continue
		}
		if strings.Contains(sig, name) {
			return true
		}
	}
	return false
}
