#![forbid(unsafe_code)]

use super::*;

fn trim_unit(id: &str, load: &str, file: &str, active: &str) -> String {
    format!("Id={id}\nLoadState={load}\nUnitFileState={file}\nActiveState={active}")
}

#[test]
fn both_trim_units_are_required_and_active_or_ambiguous_states_refuse() {
    let units = ["fstrim.timer", "fstrim.service"];
    let timer = trim_unit(units[0], "masked", "masked", "inactive");
    for (load, file, active) in [
        ("masked", "masked", "inactive"),
        ("not-found", "", "inactive"),
        ("loaded", "disabled", "inactive"),
    ] {
        let other = trim_unit(units[1], load, file, active);
        assert!(check_units(&format!("{timer}\n\n{other}\n"), &units, inactive_trim_unit).is_ok());
    }
    for (load, file, active) in [
        ("loaded", "enabled", "inactive"),
        ("loaded", "disabled", "active"),
        ("loaded", "static", "inactive"),
        ("masked", "masked", "active"),
        ("masked", "masked", "activating"),
        ("masked", "enabled", "inactive"),
        ("error", "", "inactive"),
        ("loaded", "", "inactive"),
    ] {
        let other = trim_unit(units[1], load, file, active);
        assert!(check_units(&format!("{timer}\n\n{other}"), &units, inactive_trim_unit).is_err());
        assert!(
            check_units(
                &format!("{timer}\n\n{}", trim_unit(units[0], load, file, active)),
                &units,
                inactive_trim_unit
            )
            .is_err()
        );
    }
    assert!(check_units(&timer, &units, inactive_trim_unit).is_err());
    assert!(check_units("", &units, inactive_trim_unit).is_err());
    assert!(
        check_units(
            &format!("{timer}\nActiveState=inactive"),
            &units,
            inactive_trim_unit
        )
        .is_err()
    );
}

#[test]
fn validates_unit_names_and_typed_timer_command_arrays() {
    assert!(unit_name(r"var-lib-arxcovo-linux\x2dtest.mount", ".mount"));
    assert!(!unit_name(r"var-lib-arxcovo-linux\q2dtest.mount", ".mount"));
    assert_eq!(
        unit_object_path("o \"/org/freedesktop/systemd1/unit/example_2eservice\"\n"),
        Ok("/org/freedesktop/systemd1/unit/example_2eservice")
    );
    assert!(unit_object_path("o \"/org/freedesktop/systemd1/job/4\"").is_err());
    let empty = "a(sasbttttuii) 0\n";
    for count in [2, 7] {
        let reply = empty.repeat(count);
        assert!(no_timer_commands(&reply, count).is_ok());
        assert!(no_timer_commands(&reply.replacen(") 0", ") 1", 1), count).is_err());
        assert!(no_timer_commands(&reply.replacen(empty, "", 1), count).is_err());
        assert!(no_timer_commands(&format!("{reply}{empty}"), count).is_err());
    }
}

#[test]
fn checks_the_loaded_mount_where_options_and_fragment() {
    let text = concat!(
        "Id=test.mount\nLoadState=loaded\nNeedDaemonReload=no\n",
        "FragmentPath=/etc/systemd/system/test.mount\nOptions=ro,nodiscard\nWhere=/test"
    );
    let parse = |text: &str| {
        mount_unit_path(&fields(text).unwrap(), "test.mount", b"/test").map(Path::to_path_buf)
    };
    assert_eq!(
        parse(text).unwrap(),
        Path::new("/etc/systemd/system/test.mount")
    );
    for invalid in [
        text.replace("Options=ro,nodiscard", "Options=ro,discard"),
        text.replace("Where=/test", "Where=/elsewhere"),
        text.replace("Reload=no", "Reload=yes"),
        text.replace("LoadState=loaded", "LoadState=not-found"),
        text.replace("Id=test.mount", "Id=elsewhere.mount"),
        text.replace("FragmentPath=/etc", "FragmentPath=etc"),
    ] {
        assert!(parse(&invalid).is_err());
    }
}
