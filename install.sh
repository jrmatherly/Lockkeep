#!/bin/sh
# Builds and starts Lockkeep on this computer. docs/setup.md explains what comes after.
#   ./install.sh              the first start, and each later one
#   ./install.sh --env-only   only creates .env, which holds the passwords of this install
# It never changes a .env that exists.
set -eu

names="SESSION_SECRET_KEY CONTROL_PLANE_TOKEN GATEWAY_JWT_SECRET POSTGRES_PASSWORD SETUP_TOKEN"

fail() {
	printf '\n%s\n' "$*" >&2
	exit 1
}

value() {	# value NAME: what .env has for it. Compose uses the last line too.
	sed -n "s/^$1=//p" .env | tail -n 1 | tr -d "\"'"
}

case "$*" in
"" | --env-only) ;;
*)
	echo "usage: ./install.sh [--env-only]" >&2
	exit 2
	;;
esac
CDPATH='' cd -- "$(dirname -- "$0")"
# Compose prefers a variable of the shell to the same one in .env.
# shellcheck disable=SC2086 # one word for each name
unset $names PUBLIC_URL SETUP_REOPEN CONTROL_PLANE_EXPORT_TOKEN

if [ "$*" = "" ]; then
	docker compose version >/dev/null 2>&1 ||
		fail "This needs Docker with Compose. Install it from https://docs.docker.com/get-started/get-docker/," \
			"then run ./install.sh again."
	docker info >/dev/null 2>&1 ||
		fail "Docker doesn't answer. Start Docker, check that you may use it (\"docker info\" says why not)," \
			"then run ./install.sh again."
	if [ ! -e .env ]; then
		volume=$(docker volume ls -q -f name='^lockkeep_postgres$') ||
			fail "Docker couldn't list its volumes, so an earlier install could be there. The lines above say why." \
				"Then run ./install.sh again."
		[ -z "$volume" ] || fail "Docker still has the database of an earlier install, but its password isn't here." \
			"Copy the .env of that install into this folder. Or delete that install with all its data:" \
			"./install.sh --env-only && docker compose down -v. Then run ./install.sh again."
	fi
fi

if [ ! -e .env ]; then
	umask 077
	rm -f .env.new
	for name in $names; do
		# Hexadecimal, because the password is also a part of a URL.
		printf '%s=%s\n' "$name" "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
	done >.env.new
	mv .env.new .env	# complete or not there
	echo "Created .env with new random passwords. Keep it. The database can't be opened without it."
fi
[ -r .env ] || fail "You can't read the file .env. Run this as the user who created it."
for name in $names; do
	[ -n "$(value "$name")" ] ||
		fail "The file .env has no value for $name. Add a line with $name= and at least 32 random letters" \
			"and digits, then run ./install.sh again."
done

if [ "$*" = "" ]; then
	# A container whose port was taken can lack its network at the next start. Removes only stopped ones.
	docker compose rm -f >/dev/null 2>&1 || :
	docker compose up -d --build --wait ||
		fail "Lockkeep didn't start. The lines above say why, and \"docker compose logs --tail 200\" says more." \
			"If a port is in use, stop the other program on 8090 or 8091. Then run ./install.sh again."
	address=$(value PUBLIC_URL)
	printf '\nLockkeep runs. Open this address in a browser:\n\n  %s\n' "${address:-http://localhost:8090}"
	printf '\nIn a new install, the first step asks for the address of the gateway. On this computer, it is:\n\n  %s\n' \
		"http://localhost:8091"
fi
printf '\nThe setup code, which you need for the setup and to repair the sign-in later:\n\n  %s\n\n' "$(value SETUP_TOKEN)"
