.PHONY: test lint

test:
	python -m unittest discover -s tests

lint:
	python -m ruff check .
