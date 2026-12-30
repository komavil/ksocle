//! Corpus commun avec ksocle/setup.py (tests/donnees/setup-corpus.json) : même verdict, et aucun message français une fois
//! traduit. Le secret chiffré, l'empreinte et l'image ISO sont relus par Python (tests/test_setup.py).
use serde_json::{json, Value};

fn ask(v: Value) -> Value {
    serde_json::from_str(&page_setup::traiter(&v.to_string())).unwrap()
}

#[test]
fn meme_verdict_que_l_appliance() {
    let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus: Value = serde_json::from_str(&std::fs::read_to_string(racine.join("../../tests/donnees/setup-corpus.json")).unwrap()).unwrap();
    let schema: Value = serde_json::from_str(
        &std::fs::read_to_string(racine.join("setup.schema.json")).unwrap().replace("@APPLI@", "essai")).unwrap();
    assert_eq!(ask(json!({"op": "schema", "schema": schema, "format": "essai-setup", "plus": corpus["plus"]})), json!({}));
    let mut ecarts = Vec::new();
    for cas in corpus["cas"].as_array().unwrap() {
        let mut doc = json!({"format": "essai-setup", "version": 1});
        for (k, v) in cas["doc"].as_object().unwrap() {
            doc[k] = v.clone();
        }
        let r = ask(json!({"op": "verifier", "doc": doc, "lang": "en"}));
        let e = r["errors"].as_array().unwrap_or_else(|| panic!("{r}"));
        if e.is_empty() != cas["valide"].as_bool().unwrap() {
            ecarts.push(format!("{} : attendu {}, obtenu {e:?}", cas["nom"], cas["valide"]));
        }
        if e.iter().any(|x| x.as_str().unwrap().chars().any(|c| "éèàç«".contains(c))) {
            ecarts.push(format!("{} : non traduit {e:?}", cas["nom"]));
        }
        // ce que la page écrit se relit à l'identique
        assert_eq!(ask(json!({"op": "lire", "text": r["text"]}))["doc"], doc, "{}", r["text"]);
    }
    assert!(ecarts.is_empty(), "{}", ecarts.join("\n"));
}

#[test]
fn refus_clairs() {
    let r = ask(json!({"op": "verifier", "doc": {}}));
    assert_eq!(r["error"], "schéma absent");
    assert_eq!(page_setup::traiter("pas du json").contains("error"), true);
}
