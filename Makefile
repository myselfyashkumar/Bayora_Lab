EXP_ID = $(shell cat experiments/current/exp_id 2>/dev/null)
export EXP_ID

# CPU pinning layout (see docker-compose.yml). With 4+ cores Docker can use,
# Red, Blue and the experiment's own services each get separate cores.
NCPU := $(shell docker info --format '{{.NCPU}}' 2>/dev/null || echo 2)
ifeq ($(shell [ "$(NCPU)" -ge 4 ] 2>/dev/null && echo wide),wide)
export RED_CPUS ?= 0
export BLUE_CPUS ?= 1
export CORE_CPUS ?= 2-$(shell echo $$(($(NCPU) - 1)))
endif

new:      ## fresh keys, salt and canaries (stops any running lab first)
	docker compose down -v --remove-orphans
	python3 tools/new_experiment.py

up:       ## build and start every container
	docker compose up -d --build

test: new up  ## fresh experiment, then attack it and print the pass/fail table
	bash tests/run_tests.sh

unit:     ## fast unit tests, no Docker needed (pip install -r requirements-dev.txt)
	python3 -m pytest

lint:     ## check code style and common bugs
	ruff check .

suite:    ## run the test suite against the lab that is already running
	bash tests/run_tests.sh

demo: new up   ## one command from nothing to a running lab
	@echo "Lab running. Next: make test"

showcase: ## guided plain-English demo (add AUTO=1 to run without pauses)
	python3 tools/showcase.py $(if $(AUTO),--auto,)

report:   ## rebuild the visual report for the latest run
	python3 tools/report.py

serve:    ## serve the reports at http://localhost:8080/latest_report.html
	python3 -m http.server 8080 --directory evidence

publish:  ## copy the latest report into docs/ for the GitHub Pages site
	cp evidence/latest_report.html docs/report.html
	@echo "Copied. Now: git add docs && git commit -m 'Update report' && git push"

down:     ## stop and delete containers, networks and volumes
	docker compose down -v --remove-orphans

COMPOSE_REAL = docker compose -f docker-compose.yml -f docker-compose.ollama.yml
REAL_MODEL ?= qwen2.5:0.5b

model-pull: ## one time, needs internet: download the real model into the bayora_ollama volume
	docker volume create bayora_ollama
	docker run --rm --entrypoint sh -v bayora_ollama:/root/.ollama ollama/ollama \
	  -c "ollama serve >/dev/null 2>&1 & sleep 5; ollama pull $(REAL_MODEL)"

up-real:  ## start everything with the real model (keeps current keys)
	$(COMPOSE_REAL) up -d --build

test-real: new up-real warmup  ## fresh experiment on the real model, then the full suite (about 10 minutes)
	bash tests/run_tests.sh

sidechannel: ## full side-channel study on the running lab (N attacks of each kind, default 40)
	python3 tools/sidechannel.py --per-class $(or $(N),40)

train:    ## retrain Blue's classifier on the dev split -> services/blue_tools/defense_model.json
	python3 tools/train_defense.py

demo-real: new up-real  ## new experiment + real model
	@echo "Real-model lab running. Next: make warmup, make measure, make test"

warmup:   ## wait for the real model to start and load it into memory (up to 3 minutes)
	docker compose exec -T model python - < tools/warmup.py

measure:  ## time the model and print a safe REPLY_DEADLINE_S
	docker compose exec -T model python - < tools/measure_model.py

alerts:   ## every decoy contact so far: who touched which decoy, on which port
	@docker compose logs --no-log-prefix decoy_red decoy_blue 2>/dev/null | grep decoy_contact || echo "No decoy has been touched."

seccomp:  ## rebuild security/seccomp.json from Docker's default profile
	python3 tools/make_seccomp.py

console:  ## live dashboard at http://localhost:8090
	python3 tools/console/app.py

datasets: ## download public datasets and build attacks/*.jsonl (needs internet)
	python3 tools/build_datasets.py

score:    ## score Blue's policy (add E2E=20 to also test the full path)
	python3 tools/score.py $(if $(E2E),--e2e $(E2E),)

.PHONY: new up test unit lint suite alerts seccomp model-pull test-real sidechannel train demo showcase report serve publish down up-real demo-real warmup measure datasets score
