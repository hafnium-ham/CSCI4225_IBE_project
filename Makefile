.PHONY: test run-all rehearsal clean

test:
	python3 run_tests.py

run-all:
	python3 run_all.py

rehearsal:
	python3 run_all.py --rehearsal

clean:
	rm -rf __pycache__ results_rehearsal
