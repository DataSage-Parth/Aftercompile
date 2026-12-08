import pytest
from aftercompile.cost import estimate

def spec():
    return {"schema_version":1,"currency":"USD","monthly_budget":10,
            "fixed_monthly_cost":2,"workload":{"requests_per_day":1000,"days":30,"execution_seconds":0.2,"cpu_cores":1,"memory_gb":0.5,"response_kb":10,"db_operations_per_request":2,"ai_tokens_per_request":0},
            "rates":{"requests":{"billing_unit":1000,"price_per_unit":0.1,"included_units":10000},
                     "cpu_hours":{"billing_unit":1,"price_per_unit":1},
                     "memory_gb_hours":{"billing_unit":1,"price_per_unit":1},
                     "egress_gb":{"billing_unit":1,"price_per_unit":1},
                     "db_operations":{"billing_unit":1000,"price_per_unit":0.01}}}
def test_baseline():
    baseline = estimate(spec())["scenarios"][1]
    assert baseline["usage"]["requests"] == 30000
    assert baseline["usage"]["cpu_hours"] == pytest.approx(5/3)
    assert baseline["usage"]["egress_gb"] == pytest.approx(0.3)
    assert baseline["charges"]["requests"] == 2
    assert baseline["total_estimate"] == pytest.approx(7.4)
    assert baseline["budget_status"] == "within"
def test_missing_rates():
    data = spec()
    del data["rates"]["cpu_hours"]
    baseline = estimate(data)["scenarios"][1]
    assert baseline["total_estimate"] is None
    assert baseline["budget_status"] == "unknown"
def test_growth():
    scenarios = estimate(spec())["scenarios"]
    assert scenarios[3]["usage"]["requests"] == scenarios[1]["usage"]["requests"]*5
    assert scenarios[3]["budget_status"] == "exceeded"
@pytest.mark.parametrize("value", [-1, float("nan"), float("inf"), True, "10"])
def test_invalid_numbers(value):
    data = spec()
    data["workload"]["requests_per_day"] = value
    with pytest.raises(ValueError):
        estimate(data)
def test_zero_billing_unit():
    data = spec()
    data["rates"]["requests"]["billing_unit"] = 0
    with pytest.raises(ValueError):
        estimate(data)
