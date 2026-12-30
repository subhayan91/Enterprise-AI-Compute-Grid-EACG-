#!/usr/bin/env python3
"""Is the laptop grid worth it? Every default is an ASSUMPTION: replace with pilot data."""

import argparse


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--laptops", type=int, default=1000)
    p.add_argument("--eligible", type=float, default=0.3, help="share usable at a given time")
    p.add_argument("--tok-per-sec", type=float, default=20, help="output tokens/s per laptop")
    p.add_argument("--hours-per-day", type=float, default=8)
    p.add_argument("--days", type=float, default=22)
    p.add_argument("--extra-watts", type=float, default=50)
    p.add_argument("--kwh-price", type=float, default=0.15, help="USD")
    p.add_argument("--api-price", type=float, default=0.60, help="USD per 1M tokens you avoid")
    p.add_argument("--run-cost", type=float, default=25000,
                   help="USD/month for the people and infrastructure that run the grid")
    a = p.parse_args()

    per_laptop = a.tok_per_sec * 3600 * a.hours_per_day * a.days / 1e6  # M tokens/month
    tokens = per_laptop * a.laptops * a.eligible
    power_per_m = a.extra_watts / 1000 * (1e6 / a.tok_per_sec / 3600) * a.kwh_price
    saving_per_m = a.api_price - power_per_m
    print(f"capacity                 {tokens:10,.0f} M tokens/month")
    print(f"value at API price       {tokens * a.api_price:10,.0f} USD/month")
    print(f"electricity              {tokens * power_per_m:10,.0f} USD/month")
    print(f"running the grid         {a.run_cost:10,.0f} USD/month")
    print(f"net                      {tokens * saving_per_m - a.run_cost:10,.0f} USD/month")
    if saving_per_m > 0:
        print(f"break-even fleet size    {a.run_cost / (saving_per_m * per_laptop * a.eligible):10,.0f} laptops")
    else:
        print("never breaks even: electricity alone costs more than the API")


if __name__ == "__main__":
    main()
