from scripts.ci.check import command_groups


def test_initial_time_target_is_selected_without_vm_execution():
    command = next(c for c in command_groups("rust") if c.name == "rust-connector-initial-time")
    assert command.argv[-2:] == ("--test", "connector_initial_time")
    assert "--offline" in command.argv
    assert "--ignored" not in command.argv
