import os
from importlib import resources

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
CHECKOUT = os.path.dirname(PACKAGE_DIR)
BUNDLE = os.path.join(PACKAGE_DIR, "_assets")
SKILL, CONNECTORS, EXAMPLES = "SKILL.md", "docs/references/connectors.md", "docs/references/examples.md"
PROMPTS = tuple(f"prompts/{name}.md" for name in ("universal-analyst", "evidence-investigator", "dossier-judge", "skeptic-verifier", "delayed-audit"))
CONTRACT_TEMPLATE, MODELS, POLICY = "templates/adapter-contract.template.md", "config/models.json", "config/policy.yaml"
RUNTIME_ASSETS = (SKILL, CONNECTORS, EXAMPLES, *PROMPTS, CONTRACT_TEMPLATE, MODELS, POLICY)
SKILL_BYTES = 20_000


def in_checkout():
    return not os.path.isdir(BUNDLE) and all(os.path.isfile(os.path.join(CHECKOUT, name)) for name in ("pyproject.toml", SKILL))


def asset_root():
    return CHECKOUT if in_checkout() else str(resources.files(__package__).joinpath("_assets"))


def asset_path(name):
    return os.path.join(asset_root(), *name.split("/"))


def user_path(name):
    parts = name.split("/")
    return os.path.join(CHECKOUT, *parts) if in_checkout() else os.path.join(*parts)


def user_or_bundled(user_name, bundled_name):
    own = user_path(user_name)
    return own if os.path.exists(own) else asset_path(bundled_name)


def read_asset(name):
    with open(asset_path(name), encoding="utf-8") as handle:
        return handle.read()
