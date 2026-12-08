"""Offline workload estimates using explicit user-supplied rates."""
import math

RESOURCES = ("requests", "cpu_hours", "memory_gb_hours", "egress_gb", "db_operations", "ai_tokens")

def number(data, key, default=None):
    value = data.get(key, default)
    if type(value) not in (int, float) or not 0 <= value <= 1e15:
        raise ValueError("Invalid numeric assumption: " + key)
    return float(value)

def usage(workload, multiplier):
    requests = number(workload, "requests_per_day") * number(workload, "days", 30) * multiplier
    duration = number(workload, "execution_seconds")
    return {"requests": requests,
            "cpu_hours": requests * duration * number(workload, "cpu_cores") / 3600,
            "memory_gb_hours": requests * duration * number(workload, "memory_gb") / 3600,
            "egress_gb": requests * number(workload, "response_kb") / 1e6,
            "db_operations": requests * number(workload, "db_operations_per_request"),
            "ai_tokens": requests * number(workload, "ai_tokens_per_request")}

def price(amount, rate):
    if not isinstance(rate, dict):
        raise ValueError("Invalid resource rate")
    free = number(rate, "included_units", 0)
    unit = number(rate, "billing_unit")
    if unit <= 0:
        raise ValueError("Billing unit must be positive")
    value = max(0, amount-free) / unit * number(rate, "price_per_unit")
    if not math.isfinite(value):
        raise ValueError("Cost exceeds numeric range")
    return value

def scenario(workload, rates, base, multiplier, budget):
    resources = usage(workload, multiplier)
    charges = {key: price(resources[key], rates[key]) if key in rates else None for key in RESOURCES}
    unknown = [key for key in RESOURCES if resources[key] > 0 and charges[key] is None]
    total = base + sum(v for v in charges.values() if v is not None)
    return {"multiplier": multiplier, "usage": resources, "charges": charges,
            "unpriced_resources": unknown, "priced_subtotal": total,
            "total_estimate": None if unknown else total,
            "budget_status": ("not_set" if budget is None else "exceeded" if total > budget else "unknown" if unknown else "within")}

def estimate(spec):
    if not isinstance(spec, dict) or spec.get("schema_version") != 1:
        raise ValueError("Expected cost schema version 1")
    workload, rates = spec.get("workload"), spec.get("rates")
    if not isinstance(workload, dict) or not isinstance(rates, dict) or set(rates) - set(RESOURCES):
        raise ValueError("Invalid workload or rates")
    currency = spec.get("currency")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isascii() or not currency.isalpha():
        raise ValueError("Use a three-letter currency code")
    base = number(spec, "fixed_monthly_cost", 0)
    budget = number(spec, "monthly_budget") if "monthly_budget" in spec else None
    return {"schema_version": 1, "currency": currency.upper(),
            "scenarios": [scenario(workload, rates, base, m, budget) for m in (0.5, 1, 2, 5)],
            "limitations": "Scenario arithmetic only, not measured utilization or a provider quote. User-supplied rates and assumptions; excludes unmodeled resources, taxes, tiered pricing, idle time and shared execution effects."}
