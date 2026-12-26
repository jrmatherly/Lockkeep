"""What the manifests in kubernetes/ must keep. docs/kubernetes.md is their guide."""
import re
from pathlib import Path

import pytest
import yaml

FOLDER = Path(__file__).parents[1] / "kubernetes"


def read(name: str) -> dict[tuple[str, str], dict]:
    return {(doc["kind"], doc["metadata"]["name"]): doc
            for doc in yaml.safe_load_all((FOLDER / name).read_text())}


@pytest.fixture(params=["console", "gateway"])
def name(request) -> str:
    return request.param


def deployment(name: str) -> dict:
    return read(f"{name}.yaml")["Deployment", name]["spec"]


def pod(name: str) -> dict:
    return deployment(name)["template"]["spec"]


def container(name: str) -> dict:
    [only] = pod(name)["containers"]
    return only


def variables(name: str) -> dict[str, dict]:
    return {entry["name"]: entry for entry in container(name)["env"]}


def test_the_service_finds_its_pods(name):
    service = read(f"{name}.yaml")["Service", name]["spec"]
    labels = deployment(name)["template"]["metadata"]["labels"]
    assert service["selector"] == deployment(name)["selector"]["matchLabels"] == labels
    assert labels == {"app": name}          # the guide deletes the pods by this label
    assert [port["port"] for port in service["ports"]] == [8080]
    assert [port["containerPort"] for port in container(name)["ports"]] == [8080]


def test_the_console_and_the_gateway_find_each_other():
    assert variables("console")["GATEWAY_BASE_URL"]["value"] == "http://gateway:8080"
    assert variables("gateway")["CONTROL_PLANE_URL"]["value"] == "http://console:8080"


def test_no_variable_comes_from_a_service(name):
    """A Service `gateway` would set GATEWAY_PORT to an address, and the supervisor would stop."""
    assert pod(name)["enableServiceLinks"] is False


def test_one_console_and_two_gateways():
    """A sign-in in progress is in the console's memory. With three gateways, two can restart at
    the same time."""
    assert deployment("console")["replicas"] == 1
    assert deployment("console")["strategy"] == {"type": "Recreate"}
    assert deployment("gateway")["replicas"] == 2
    assert deployment("gateway")["strategy"] == {
        "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1}}


def test_a_drain_leaves_one_gateway():
    """Without the last line, two pods that wait for the setup would block the drain of a node."""
    assert read("gateway.yaml")["PodDisruptionBudget", "gateway"]["spec"] == {
        "maxUnavailable": 1, "selector": {"matchLabels": {"app": "gateway"}},
        "unhealthyPodEvictionPolicy": "AlwaysAllow"}


def test_a_gateway_that_stops_still_answers_for_a_moment():
    """Nodes send it requests until they know that it stops. Then the supervisor's 30 s for open
    requests have to fit into the time that Kubernetes gives the pod."""
    assert container("gateway")["lifecycle"] == {
        "preStop": {"exec": {"command": ["sleep", "5"]}}}
    assert pod("gateway")["terminationGracePeriodSeconds"] == 5 + 30 + 5


def test_the_gateways_run_on_different_nodes_if_they_can():
    """A cluster with one node must still start both."""
    assert pod("gateway")["topologySpreadConstraints"] == [{
        "maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
        "whenUnsatisfiable": "ScheduleAnyway",
        "labelSelector": {"matchLabels": {"app": "gateway"}}}]


def test_probes(name):
    checks = {kind: probe["httpGet"] for kind, probe in container(name).items()
              if kind.endswith("Probe") and kind != "startupProbe"}
    assert checks == {"livenessProbe": {"path": "/healthz", "port": 8080},
                      "readinessProbe": {"path": "/readyz", "port": 8080}}


def test_probes_have_the_usual_patience():
    """One slow answer must not restart the console, or keep a ready pod away from people."""
    probes = [container("console")["livenessProbe"], container("console")["readinessProbe"],
              container("gateway")["readinessProbe"]]
    assert [probe.keys() for probe in probes] == [{"httpGet"}] * 3


def test_a_waiting_gateway_is_not_killed():
    """Nothing answers before the first version. Kubernetes starts the liveness probe only after
    the startup probe passed."""
    assert container("gateway")["startupProbe"] == {
        "httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 10,
        "failureThreshold": 8640}


def test_the_liveness_probe_outlasts_a_try():
    """Twice the 60 s for a config, and twice the 30 s for a stop: "Restarts and probes" in
    gateway/README.md. The first failure can come right at the start of the try."""
    probe = container("gateway")["livenessProbe"]
    assert probe["periodSeconds"] * (probe["failureThreshold"] - 1) > 180


def test_a_pod_has_no_rights_that_it_does_not_need(name):
    assert pod(name)["automountServiceAccountToken"] is False
    assert pod(name)["securityContext"] == {
        "runAsNonRoot": True, "runAsUser": {"console": 10001, "gateway": 1000}[name],
        "seccompProfile": {"type": "RuntimeDefault"}}
    assert container(name)["securityContext"] == {
        "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]}}
    assert pod(name)["volumes"] == [{"name": "tmp", "emptyDir": {}}]
    assert container(name)["volumeMounts"] == [{"name": "tmp", "mountPath": "/tmp"}]


def test_pods_have_their_names():
    assert variables("gateway")["POD_NAME"]["valueFrom"] == {
        "fieldRef": {"fieldPath": "metadata.name"}}


def test_the_console_keeps_no_key():
    assert "SECRETS_DIR" not in variables("console")
    assert "gateway-keys" not in yaml.safe_dump(pod("console"))
    assert container("gateway")["envFrom"] == [{"secretRef": {"name": "gateway-keys"}}]


def test_each_variable_reads_the_key_of_its_own_name(name):
    for variable, entry in variables(name).items():
        if ref := entry.get("valueFrom", {}).get("secretKeyRef"):
            assert ref == {"name": "lockkeep", "key": variable}
    assert "CONTROL_PLANE_TOKEN" in variables(name)     # both need it, and it is the same one


def test_every_secret_that_a_pod_needs_is_in_the_example():
    assert all(doc.keys() == {"apiVersion", "kind", "metadata", "stringData"}
               for doc in read("secrets.example.yaml").values())
    example = {secret: doc["stringData"] for (_, secret), doc in
               read("secrets.example.yaml").items()}
    used = {(ref["name"], ref["key"]) for name in ("console", "gateway")
            for entry in variables(name).values()
            if (ref := entry.get("valueFrom", {}).get("secretKeyRef"))}
    # The setup's page names these two, and the gateway's config needs them.
    used |= {("gateway-keys", "GATEWAY_JWT_SECRET"), ("gateway-keys", "GATEWAY_POSTGRES_URL")}
    assert used == {(secret, key) for secret, values in example.items() for key in values}
    assert {value for values in example.values() for value in values.values()} == {"replace-me"}


def test_an_apply_does_not_need_or_replace_the_secrets():
    """With the example among the resources, an apply would write `replace-me` over real keys."""
    file = yaml.safe_load((FOLDER / "kustomization.yaml").read_text())
    assert file["resources"] == ["console.yaml", "gateway.yaml"]
    # Other keys could change what the tests above read, such as the number of pods.
    assert file.keys() == {"resources", "images"}


def test_the_guide_applies_the_reader_s_own_secrets():
    guide = (FOLDER.parent / "docs" / "kubernetes.md").read_text()
    [settings] = re.findall(r"^```yaml\n(namespace: .*?)^```", guide, re.S | re.M)
    assert yaml.safe_load(settings)["resources"] == ["../Lockkeep/kubernetes", "secrets.yaml"]


def test_the_gateway_image_is_not_ours():
    """Nobody may publish it, so without a change the pods must find no image."""
    assert container("gateway")["image"] == "registry.example.com/gateway-supervisor"
