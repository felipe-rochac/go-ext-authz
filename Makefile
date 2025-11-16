SHELL := /bin/bash


.PHONY: gen-certs up down logs curl-token curl-app


gen-certs:
	bash certs/gen.sh

up:
	docker compose up --build -d

down:
	docker compose down -v

logs:
	docker compose logs -f --tail=200

curl-token:
	@echo "Requesting token..."
	curl -s -X POST http://localhost:8000/token -d '{"sub":"user-123","aud":"demo-aud"}' -H 'content-type: application/json' | jq .

curl-app:
	@echo "Hitting app through Envoy (with token)..."
	TOKEN=$$(curl -s -X POST http://localhost:8000/token -d '{"sub":"user-123","aud":"demo-aud"}' -H 'content-type: application/json' | jq -r .token); \
	curl -i -H "Authorization: Bearer $$TOKEN" http://localhost:8080/

run:
	make gen-certs
	docker compose up --build -d
	# Tail logs
	make logs
	# Get a token
	echo '{"sub":"user-123","aud":"demo-aud"}' | curl -s -X POST http://localhost:8000/token -H 'content-type: application/json'
	# Call the app through Envoy using the token (adds x-actor/x-aud headers)
	make curl-app