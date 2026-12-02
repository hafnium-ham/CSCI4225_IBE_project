.PHONY: test bench bench-ops report rehearsal run-all

test:
	python3 run_tests.py

bench:
	python3 bench.py

bench-ops:
	python3 bench_ops.py
	python3 plot_ops.py
	python3 opcounts.py
	python3 make_ops_tables.py

report:
	python3 make_report_assets.py
	python3 make_ops_tables.py

rehearsal:
	python3 run_all.py --rehearsal

run-all:
	python3 run_all.py
