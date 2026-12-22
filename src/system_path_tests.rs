use winreg::enums::REG_BINARY;

use super::*;

const DIR: &str = r"C:\Program Files\reverse-tunnel";

#[test]
fn a_directory_is_appended_after_the_entries_there() {
    assert_eq!(
        with_entry(r"C:\Windows;C:\Tools", DIR).unwrap(),
        format!(r"C:\Windows;C:\Tools;{DIR}")
    );
}

#[test]
fn a_directory_is_the_whole_path_when_there_was_none() {
    assert_eq!(with_entry("", DIR).unwrap(), DIR);
}

#[test]
fn a_directory_after_a_trailing_separator_keeps_the_separator_after_it() {
    assert_eq!(with_entry(r"C:\Windows;", DIR).unwrap(), format!(r"C:\Windows;{DIR};"));
}

#[test]
fn removing_the_directory_that_was_added_gives_the_path_back_exactly() {
    for path in ["", "A", "A;B", "A;B;", "A;;B", ";"] {
        let added = with_entry(path, DIR).unwrap();

        assert_eq!(without_entry(&added, DIR).unwrap(), path, "{path:?} became {added:?}");
    }
}

#[test]
fn an_entry_that_only_starts_with_the_directory_does_not_name_it() {
    let longer = format!("{DIR}-old");
    assert_eq!(with_entry(&longer, DIR).unwrap(), format!("{longer};{DIR}"));
    assert_eq!(without_entry(&longer, DIR), None);
    assert_eq!(without_entry(&format!(r"{DIR}\bin"), DIR), None);
}

#[test]
fn every_entry_equal_to_the_directory_is_removed_and_nothing_else_changes() {
    let path = format!(r"C:\Windows;;{DIR};C:\Tools\;{DIR};%SystemRoot%\x;");

    assert_eq!(
        without_entry(&path, DIR).unwrap(),
        r"C:\Windows;;C:\Tools\;%SystemRoot%\x;"
    );
}

#[test]
fn the_first_and_last_entries_take_their_separator_with_them() {
    assert_eq!(
        without_entry(&format!(r"{DIR};C:\Windows"), DIR).unwrap(),
        r"C:\Windows"
    );
    assert_eq!(
        without_entry(&format!(r"C:\Windows;{DIR}"), DIR).unwrap(),
        r"C:\Windows"
    );
    assert_eq!(without_entry(DIR, DIR).unwrap(), "");
}

#[test]
fn a_path_that_does_not_name_the_directory_is_left_alone() {
    assert_eq!(without_entry(r"C:\Windows;;C:\Tools\;", DIR), None);
    assert_eq!(without_entry("", DIR), None);
}

#[test]
fn a_path_value_survives_being_stored_and_read_back() {
    let text = r"C:\Windows;%SystemRoot%\Ünï";
    let bytes = encode(text);

    assert_eq!(bytes.len(), (text.encode_utf16().count() + 1) * 2, "one NUL ends it");
    assert_eq!(decode_path(&bytes).unwrap(), text);
    assert!(decode_path(&bytes[1..]).is_err(), "half a code unit is not text");
}

#[test]
fn an_entry_written_another_way_is_not_ours() {
    for other in [
        DIR.to_uppercase(),
        format!(r"{DIR}\"),
        format!(r#""{DIR}""#),
        r"%ProgramFiles%\reverse-tunnel".to_string(),
    ] {
        assert_eq!(without_entry(&other, DIR), None, "{other}");
        assert_eq!(with_entry(&other, DIR).unwrap(), format!("{other};{DIR}"));
        assert_eq!(without_entry(&format!("{other};{DIR}"), DIR).unwrap(), other);
    }
}

/// A registry key of the test's own, from a file in `dir` that only this process has loaded.
fn key_in(dir: &tempfile::TempDir) -> RegKey {
    RegKey::load_app_key(dir.path().join("hive"), true).unwrap()
}

#[test]
fn an_absent_path_is_created_as_an_expandable_string() {
    let dir = tempfile::tempdir().unwrap();
    let key = key_in(&dir);

    assert!(edit_in(&key, DIR, with_entry).unwrap());

    let value = key.get_raw_value(NAME).unwrap();
    assert_eq!(value.vtype, REG_EXPAND_SZ);
    assert_eq!(decode_path(&value.bytes).unwrap(), DIR);
}

#[test]
fn a_path_that_is_not_a_string_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let key = key_in(&dir);
    let bytes = vec![1, 2, 3];
    let value = RegValue {
        bytes: bytes.clone().into(),
        vtype: REG_BINARY,
    };
    key.set_raw_value(NAME, &value).unwrap();

    let err = edit_in(&key, DIR, with_entry).unwrap_err();

    assert!(err.to_string().contains("is not a string"), "{err:#}");
    let after = key.get_raw_value(NAME).unwrap();
    assert_eq!((after.bytes.to_vec(), after.vtype), (bytes, REG_BINARY));
}

/// The machine `Path` may be a plain string, whose `%VAR%`s Windows does not expand: it stays one.
#[test]
fn a_changed_path_keeps_its_entries_and_its_type() {
    let dir = tempfile::tempdir().unwrap();
    let key = key_in(&dir);
    for vtype in [REG_SZ, REG_EXPAND_SZ] {
        let value = RegValue {
            bytes: encode(r"C:\Windows").into(),
            vtype: vtype.clone(),
        };
        key.set_raw_value(NAME, &value).unwrap();

        assert!(edit_in(&key, DIR, with_entry).unwrap());

        let after = key.get_raw_value(NAME).unwrap();
        assert_eq!(decode_path(&after.bytes).unwrap(), format!(r"C:\Windows;{DIR}"));
        assert_eq!(after.vtype, vtype);
    }
}

#[test]
fn a_path_with_nothing_to_change_is_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let key = key_in(&dir);

    assert!(!edit_in(&key, DIR, without_entry).unwrap());
    assert_eq!(key.get_raw_value(NAME).unwrap_err().kind(), ErrorKind::NotFound);

    assert!(edit_in(&key, DIR, with_entry).unwrap());
    assert!(!edit_in(&key, DIR, with_entry).unwrap());
}
