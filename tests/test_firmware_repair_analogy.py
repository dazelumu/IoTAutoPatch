from repair_tool.firmware.repair_analogy import retrieve_repair_analogies


def test_hnap_fatal_case_retrieves_source_boundary_analogy():
    result = retrieve_repair_analogies({
        "protocol": "http-ascii-hnap-soapaction-port80",
        "outcome": "fatal_exit",
        "source": "HTTP_SOAPACTION",
    })
    assert result["schema"] == "repair-analogy-index-v1"
    assert result["analogies"][0]["preferred_layer"] == "input_lookup_return"
    assert "downstream_copy_noop" in result["analogies"][0]["avoid"]


def test_analogies_never_authorize_or_supply_addresses():
    result = retrieve_repair_analogies({"outcome": "fatal_exit",
                                        "source": "request_field"})
    assert result["status"] == "advisory"
    assert result["analogies"]
    assert all("site" not in item and "address" not in item
               for item in result["analogies"])
