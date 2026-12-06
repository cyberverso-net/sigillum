use super::*;

fn krate(name: &str, version: &str) -> Crate {
    (name.to_owned(), version.to_owned())
}

#[test]
fn comments_and_literals_are_not_counted() {
    let text = r##"
        // unsafe { }
        /* unsafe fn f() {} */
        /// unsafe impl
        const A: &str = "unsafe { }";
        const B: &str = r#"unsafe fn"#;
        const C: char = 'u';
    "##;
    assert_eq!(count_source(text).unwrap().total(), 0);
}

#[test]
fn classification() {
    let text = r#"
        fn a() { unsafe { } }
        unsafe fn b() {}
        unsafe extern "C" fn c() {}
        unsafe extern fn d() {}
        unsafe extern "C" { fn e(); }
        unsafe impl Send for X {}
        unsafe trait T {}
        unsafe auto trait U {}
        #[unsafe(no_mangle)]
        extern "C" fn f() {}
        macro_rules! m { () => { unsafe { } } }
    "#;
    let counts = count_source(text).unwrap();
    assert_eq!(
        counts,
        Counts {
            blocks: 2,
            fns: 3,
            impls: 1,
            traits: 2,
            externs: 1,
            other: 1,
        }
    );
}

#[test]
fn untokenisable_source_is_an_error() {
    assert!(count_source("fn a() { \"unterminated }").is_err());
}

#[test]
fn tree_lines() {
    assert_eq!(
        parse_line("0sigillum-pki v0.0.0 (/some/path/crates/sigillum-pki)"),
        Some((0, krate("sigillum-pki", "0.0.0"), false))
    );
    assert_eq!(
        parse_line("12zerocopy-derive v0.8.63 (proc-macro)"),
        Some((12, krate("zerocopy-derive", "0.8.63"), true))
    );
    assert_eq!(
        parse_line("3libc v0.2.191"),
        Some((3, krate("libc", "0.2.191"), false))
    );
    assert_eq!(parse_line("libc v0.2.191"), None);
    assert_eq!(parse_line(""), None);
}

#[test]
fn run_time_stops_at_a_procedural_macro() {
    let lines = [
        "0pki v0.0.0 (/p)",
        "1other v1.0.0",
        "2shared v1.0.0",
        "1candidate v1.0.0",
        "2runtime v1.0.0",
        "2derive v1.0.0 (proc-macro)",
        "3syn v2.0.0",
        "3shared v1.0.0",
        "2after v1.0.0",
        "1unrelated v1.0.0",
        "2syn v2.0.0",
    ]
    .map(|l| parse_line(l).unwrap());
    let tree = subtree(&lines, &["candidate"]);
    let expected: BTreeMap<Crate, bool> = [
        (krate("candidate", "1.0.0"), true),
        (krate("runtime", "1.0.0"), true),
        (krate("derive", "1.0.0"), false),
        (krate("syn", "2.0.0"), false),
        (krate("shared", "1.0.0"), false),
        (krate("after", "1.0.0"), true),
    ]
    .into_iter()
    .collect();
    assert_eq!(tree, expected);
}

#[test]
fn baseline_comparison() {
    let all: BTreeSet<Crate> = [krate("a", "1.0.0"), krate("b", "1.0.0")].into();
    let run: BTreeSet<Crate> = [krate("a", "1.0.0")].into();
    assert_eq!(before(&krate("a", "1.0.0"), &all, &run), Before::RunTime);
    assert_eq!(before(&krate("b", "1.0.0"), &all, &run), Before::BuildTime);
    assert_eq!(before(&krate("a", "2.0.0"), &all, &run), Before::Absent);
    assert_eq!(before(&krate("c", "1.0.0"), &all, &run), Before::Absent);
}

/// A temporary crate source tree, removed on drop.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pq-backend-unsafe-count-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, text) in files {
            let path = dir.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Self(dir)
    }

    fn names(&self, tree: &ModuleTree) -> Vec<String> {
        let mut names: Vec<String> = tree
            .files
            .iter()
            .map(|f| {
                f.strip_prefix(&self.0)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn module_tree_follows_declarations_only() {
    let fixture = Fixture::new(
        "walk",
        &[
            (
                "src/lib.rs",
                r#"
                mod a;
                #[cfg(test)]
                mod tests;
                #[path = "other/renamed.rs"]
                mod b;
                mod inline {
                    mod nested;
                }
                cfg_if! { if #[cfg(unix)] { mod unix; } }
                include!("included.rs");
                macro_rules! gen { ($n:ident) => { mod $n; } }
                mod missing;
                "#,
            ),
            ("src/a.rs", "mod child;"),
            ("src/a/child.rs", "unsafe fn c() {}"),
            (
                "src/tests/mod.rs",
                "const E: &str = include_str!(\"expected.rs\");",
            ),
            ("src/tests/expected.rs", "unsafe fn never() {}"),
            ("src/other/renamed.rs", "mod sub;"),
            ("src/other/sub.rs", ""),
            ("src/inline/nested.rs", ""),
            ("src/unix.rs", ""),
            ("src/included.rs", ""),
            ("src/unreached.rs", "unsafe fn never() {}"),
        ],
    );
    let tree = module_tree(&fixture.0.join("src/lib.rs"));
    assert_eq!(
        fixture.names(&tree),
        [
            "src/a.rs",
            "src/a/child.rs",
            "src/included.rs",
            "src/inline/nested.rs",
            "src/lib.rs",
            "src/other/renamed.rs",
            "src/other/sub.rs",
            "src/tests/mod.rs",
            "src/unix.rs",
        ]
    );
    assert_eq!(tree.unresolved, ["mod $n in src", "mod missing in src"]);
    assert!(tree.errors.is_empty(), "{:?}", tree.errors);
    assert_eq!(tree.counts.fns, 1);
    assert_eq!(tree.counts.total(), 1);
}

#[test]
fn every_path_attribute_is_followed() {
    let fixture = Fixture::new(
        "paths",
        &[
            (
                "src/lib.rs",
                r#"
                #[cfg_attr(target_arch = "mips", path = "mips/a.rs")]
                #[cfg_attr(target_arch = "sparc", path = "sparc/a.rs")]
                pub(crate) mod a;
                #[cfg_attr(unix, path = "unix_b.rs")]
                #[path = "plain_b.rs"]
                mod b;
                mod inline {
                    #[cfg_attr(windows, path = "win.rs")]
                    mod c;
                }
                "#,
            ),
            ("src/a.rs", ""),
            ("src/mips/a.rs", ""),
            ("src/sparc/a.rs", ""),
            ("src/b.rs", "unsafe fn never() {}"),
            ("src/unix_b.rs", ""),
            ("src/plain_b.rs", ""),
            ("src/inline/c.rs", ""),
            ("src/inline/win.rs", ""),
        ],
    );
    let tree = module_tree(&fixture.0.join("src/lib.rs"));
    assert_eq!(
        fixture.names(&tree),
        [
            "src/a.rs",
            "src/inline/c.rs",
            "src/inline/win.rs",
            "src/lib.rs",
            "src/mips/a.rs",
            "src/plain_b.rs",
            "src/sparc/a.rs",
            "src/unix_b.rs",
        ]
    );
    assert!(tree.unresolved.is_empty(), "{:?}", tree.unresolved);
    assert_eq!(tree.counts.total(), 0);
}

#[test]
fn a_declaration_in_a_macro_falls_back_to_the_crate_root() {
    let fixture = Fixture::new(
        "macro",
        &[
            ("src/lib.rs", "mod macros;\nm!();"),
            (
                "src/macros.rs",
                "macro_rules! m { ($n:ident) => { mod types; mod absent; mod $n { unsafe fn i() {} } } }",
            ),
            ("src/types.rs", "unsafe fn t() {}"),
        ],
    );
    let tree = module_tree(&fixture.0.join("src/lib.rs"));
    assert_eq!(
        fixture.names(&tree),
        ["src/lib.rs", "src/macros.rs", "src/types.rs"]
    );
    assert_eq!(tree.unresolved, ["mod absent in src/macros"]);
    assert_eq!(tree.counts.total(), 2);
}

#[test]
fn unreadable_and_untokenisable_files_are_errors() {
    let fixture = Fixture::new(
        "errors",
        &[
            ("src/lib.rs", "mod bad;"),
            ("src/bad.rs", "fn a() { \"open }"),
        ],
    );
    let tree = module_tree(&fixture.0.join("src/lib.rs"));
    assert_eq!(tree.errors.len(), 1, "{:?}", tree.errors);
    let missing = module_tree(&fixture.0.join("src/none.rs"));
    assert_eq!(missing.errors.len(), 1, "{:?}", missing.errors);
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_not_followed() {
    let fixture = Fixture::new(
        "links",
        &[
            ("src/lib.rs", "mod linked;"),
            ("elsewhere.rs", "unsafe fn x() {}"),
        ],
    );
    std::os::unix::fs::symlink(
        fixture.0.join("elsewhere.rs"),
        fixture.0.join("src/linked.rs"),
    )
    .unwrap();
    let tree = module_tree(&fixture.0.join("src/lib.rs"));
    assert_eq!(fixture.names(&tree), ["src/lib.rs"]);
    assert_eq!(tree.unresolved.len(), 1, "{:?}", tree.unresolved);
}

/// Counts the `unsafe` keyword in one source file.
fn count_source(text: &str) -> Result<Counts, String> {
    let stream: TokenStream = text.parse().map_err(|e| format!("{e}"))?;
    let mut counts = Counts::default();
    count_stream(stream, &mut counts);
    Ok(counts)
}
