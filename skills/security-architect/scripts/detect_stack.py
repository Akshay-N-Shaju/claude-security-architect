#!/usr/bin/env python3
"""Fingerprint a codebase for a security audit.

Prints JSON: languages, frameworks, mobile/IaC/CI presence, lockfiles,
candidate entry-point files, suspicious files (.env, keys, tfstate), and
which reference playbooks to load. Standard library only.

Usage: detect_stack.py [target_dir] [--max-files N]
"""
import json
import os
import re
import sys
from collections import Counter

SKIP_DIRS = {
    "node_modules", ".git", "vendor", "dist", "build", ".next", ".nuxt", "out",
    "target", "__pycache__", ".venv", "venv", "env", ".tox", "Pods", ".gradle",
    ".idea", ".vscode", "coverage", ".terraform", "bower_components", ".dart_tool",
    "DerivedData", ".expo", ".svelte-kit", "security-audit",
}

EXT_LANG = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".kt": "kotlin", ".kts": "kotlin", ".go": "go", ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".rs": "rust", ".swift": "swift", ".m": "objective-c",
    ".dart": "dart", ".scala": "scala", ".ex": "elixir", ".exs": "elixir",
    ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".h": "c", ".vue": "vue", ".svelte": "svelte",
    ".tf": "terraform", ".sol": "solidity",
}

# dependency name (regex, matched against manifest text) -> framework label
FRAMEWORK_PATTERNS = {
    "package.json": {
        r'"express"': "express", r'"fastify"': "fastify", r'"@nestjs/core"': "nestjs",
        r'"koa"': "koa", r'"next"': "nextjs", r'"nuxt"': "nuxt", r'"@remix-run/': "remix",
        r'"react"': "react", r'"vue"': "vue", r'"@angular/core"': "angular",
        r'"svelte"': "svelte", r'"react-native"': "react-native", r'"expo"': "expo",
        r'"@capacitor/core"': "capacitor", r'"cordova': "cordova", r'"electron"': "electron",
        r'"graphql"': "graphql", r'"@apollo/server"|"apollo-server': "apollo",
        r'"socket\.io"': "socket.io", r'"ws"': "websockets", r'"prisma"|"@prisma/client"': "prisma",
        r'"sequelize"': "sequelize", r'"mongoose"': "mongoose", r'"typeorm"': "typeorm",
        r'"jsonwebtoken"|"jose"': "jwt", r'"passport"': "passport", r'"next-auth"|"@auth/': "authjs",
        r'"firebase"|"firebase-admin"': "firebase", r'"@supabase/supabase-js"': "supabase",
        r'"openai"|"@anthropic-ai/sdk"|"langchain"|"@langchain/|"ai"': "llm",
        r'"@modelcontextprotocol/sdk"': "mcp", r'"@trpc/server"': "trpc",
    },
    "requirements": {
        r"(?im)^django\b": "django", r"(?im)^flask\b": "flask", r"(?im)^fastapi\b": "fastapi",
        r"(?im)^djangorestframework\b": "drf", r"(?im)^sqlalchemy\b": "sqlalchemy",
        r"(?im)^(pyjwt|python-jose)\b": "jwt", r"(?im)^(openai|anthropic|langchain\S*|llama[-_]index)\b": "llm",
        r"(?im)^(graphene|strawberry-graphql|ariadne)\b": "graphql", r"(?im)^celery\b": "celery",
        r"(?im)^(torch|transformers)\b": "ml", r"(?im)^mcp\b": "mcp",
    },
    "go.mod": {
        r"gin-gonic/gin": "gin", r"labstack/echo": "echo", r"gofiber/fiber": "fiber",
        r"go-chi/chi": "chi", r"gorilla/mux": "gorilla", r"golang-jwt|dgrijalva/jwt-go": "jwt",
        r"gqlgen": "graphql", r"google\.golang\.org/grpc": "grpc",
    },
    "java": {
        r"spring-boot": "spring-boot", r"spring-security": "spring-security",
        r"jackson-databind": "jackson", r"log4j-core": "log4j", r"hibernate": "hibernate",
        r"mybatis": "mybatis", r"com\.android\.application": "android", r"graphql-java": "graphql",
    },
    "Gemfile": {r"['\"]rails['\"]": "rails", r"['\"]devise['\"]": "devise", r"['\"]sinatra['\"]": "sinatra"},
    "composer.json": {r'"laravel/framework"': "laravel", r'"symfony/': "symfony"},
    "csproj": {r"Microsoft\.AspNetCore": "aspnetcore", r"Newtonsoft\.Json": "json.net"},
    "Cargo.toml": {r"actix-web": "actix", r"\baxum\b": "axum", r"\brocket\b": "rocket", r"\bsqlx\b": "sqlx"},
    "pubspec.yaml": {r"flutter:": "flutter"},
}

LOCKFILES = [
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "Pipfile.lock",
    "poetry.lock", "uv.lock", "requirements.txt", "go.sum", "Gemfile.lock",
    "composer.lock", "Cargo.lock", "packages.lock.json", "gradle.lockfile",
    "Podfile.lock", "pubspec.lock", "Package.resolved",
]

SUSPICIOUS_NAMES = re.compile(
    r"(^\.env(\..+)?$|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|\.keystore$|id_rsa|id_ed25519|"
    r"terraform\.tfstate|credentials(\.json)?$|service[-_]?account.*\.json$|\.htpasswd$|"
    r"google-services\.json$|GoogleService-Info\.plist$|\.npmrc$|\.pypirc$|secrets?\.(ya?ml|json)$)",
    re.I,
)
SAFE_ENV_SUFFIX = re.compile(r"\.(example|sample|template|dist)$", re.I)

ENTRY_HINTS = re.compile(
    r"(routes?|router|controllers?|handlers?|views|api|endpoints?|resolvers?|server|app|main|urls|middleware|graphql|socket|webhooks?)",
    re.I,
)


def read_text(path, limit=400_000):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(limit)
    except OSError:
        return ""


def main():
    args = sys.argv[1:]
    max_files = 60000
    if "--max-files" in args:
        i = args.index("--max-files")
        max_files = int(args[i + 1])
        del args[i : i + 2]
    root = os.path.abspath(args[0] if args else ".")

    langs = Counter()
    frameworks = set()
    lockfiles, suspicious, entry_files, manifests = [], [], [], []
    flags = {
        "android": False, "ios": False, "flutter": False, "react_native": False,
        "terraform": False, "kubernetes": False, "docker": False, "helm": False,
        "github_actions": False, "gitlab_ci": False, "serverless": False,
        "cloudformation": False, "firebase_rules": False, "openapi": False,
        "graphql_schema": False, "git_repo": os.path.isdir(os.path.join(root, ".git")),
    }
    seen = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".xcassets")]
        rel_dir = os.path.relpath(dirpath, root)
        if ".github" + os.sep + "workflows" in os.path.join(rel_dir, "") or rel_dir.endswith(os.path.join(".github", "workflows")):
            if any(f.endswith((".yml", ".yaml")) for f in filenames):
                flags["github_actions"] = True
        if os.path.basename(dirpath) == "templates" and "Chart.yaml" in os.listdir(os.path.dirname(dirpath) or "."):
            flags["helm"] = True
        for fn in filenames:
            seen += 1
            if seen > max_files:
                truncated = True
                break
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fn)[1].lower()
            if ext in EXT_LANG:
                langs[EXT_LANG[ext]] += 1

            if fn in LOCKFILES:
                lockfiles.append(rel)
            if SUSPICIOUS_NAMES.search(fn) and not SAFE_ENV_SUFFIX.search(fn):
                suspicious.append(rel)

            # manifests -> frameworks
            key = None
            if fn == "package.json":
                key = "package.json"
            elif fn.startswith("requirements") and fn.endswith(".txt") or fn in ("pyproject.toml", "Pipfile"):
                key = "requirements"
            elif fn == "go.mod":
                key = "go.mod"
            elif fn in ("pom.xml", "build.gradle", "build.gradle.kts"):
                key = "java"
            elif fn == "Gemfile":
                key = "Gemfile"
            elif fn == "composer.json":
                key = "composer.json"
            elif ext == ".csproj":
                key = "csproj"
            elif fn == "Cargo.toml":
                key = "Cargo.toml"
            elif fn == "pubspec.yaml":
                key = "pubspec.yaml"
            if key:
                manifests.append(rel)
                text = read_text(path)
                if key == "pyproject.toml" or fn == "pyproject.toml":
                    # pyproject deps are quoted strings; normalize to line starts
                    text = "\n".join(re.findall(r'["\']([A-Za-z0-9_.\-]+)', text))
                for pat, name in FRAMEWORK_PATTERNS[key].items():
                    if re.search(pat, text):
                        frameworks.add(name)

            # platform flags
            if fn == "AndroidManifest.xml":
                flags["android"] = True
            elif fn == "Info.plist" or ext in (".xcodeproj", ".entitlements") or fn == "Podfile":
                flags["ios"] = True
            elif fn == "pubspec.yaml":
                flags["flutter"] = True
            elif ext == ".tf":
                flags["terraform"] = True
            elif fn == "Dockerfile" or fn.startswith("Dockerfile.") or fn.endswith(".dockerfile") or fn.startswith("docker-compose") or fn.startswith("compose."):
                flags["docker"] = True
            elif fn == "Chart.yaml":
                flags["helm"] = True
            elif fn == ".gitlab-ci.yml":
                flags["gitlab_ci"] = True
            elif fn in ("serverless.yml", "serverless.yaml", "template.yaml", "samconfig.toml"):
                flags["serverless"] = True
            elif fn in ("firestore.rules", "database.rules.json", "storage.rules"):
                flags["firebase_rules"] = True
            elif re.search(r"(openapi|swagger).*\.(ya?ml|json)$", fn, re.I):
                flags["openapi"] = True
            elif ext in (".graphql", ".gql"):
                flags["graphql_schema"] = True
            if ext in (".yml", ".yaml") and not flags["kubernetes"]:
                head = read_text(path, 4000)
                if re.search(r"(?m)^apiVersion:", head) and re.search(r"(?m)^kind:", head):
                    flags["kubernetes"] = True
                if "AWSTemplateFormatVersion" in head:
                    flags["cloudformation"] = True

            if ext in EXT_LANG and EXT_LANG[ext] not in ("terraform",) and ENTRY_HINTS.search(rel) and "test" not in rel.lower():
                entry_files.append(rel)
        if truncated:
            break

    if "react-native" in frameworks or "expo" in frameworks:
        flags["react_native"] = True
    if "android" in frameworks:
        flags["android"] = True

    backend_fw = {"express", "fastify", "nestjs", "koa", "nextjs", "nuxt", "remix", "django", "flask",
                  "fastapi", "gin", "echo", "fiber", "chi", "gorilla", "spring-boot", "rails", "sinatra",
                  "laravel", "symfony", "aspnetcore", "actix", "axum", "rocket", "trpc"}
    frontend_fw = {"react", "vue", "angular", "svelte", "nextjs", "nuxt", "remix", "electron"}
    server_langs = {"python", "java", "kotlin", "go", "ruby", "php", "csharp", "rust", "elixir", "scala"}

    refs = []
    if frameworks & backend_fw or set(langs) & server_langs:
        refs += ["references/backend-api.md", "references/stacks.md"]
    if frameworks & frontend_fw or langs.get("vue") or langs.get("svelte"):
        refs.append("references/frontend.md")
    if any(flags[k] for k in ("android", "ios", "flutter", "react_native")) or {"capacitor", "cordova"} & frameworks:
        refs.append("references/mobile.md")
    if any(flags[k] for k in ("terraform", "kubernetes", "docker", "helm", "github_actions", "gitlab_ci",
                              "serverless", "cloudformation", "firebase_rules")) or {"firebase", "supabase"} & frameworks:
        refs.append("references/cloud-iac-cicd.md")
    if {"graphql", "apollo", "socket.io", "websockets", "llm", "mcp", "grpc", "trpc"} & frameworks or flags["graphql_schema"]:
        refs.append("references/specialized.md")
    if not refs:
        refs = ["references/backend-api.md", "references/frontend.md"]

    out = {
        "target": root,
        "files_scanned": min(seen, max_files),
        "truncated": truncated,
        "languages": dict(langs.most_common()),
        "frameworks": sorted(frameworks),
        "platform": {k: v for k, v in flags.items() if v},
        "manifests": sorted(manifests)[:50],
        "lockfiles": sorted(lockfiles)[:50],
        "suspicious_files": sorted(suspicious)[:100],
        "entry_point_candidates": sorted(entry_files)[:150],
        "entry_point_candidates_total": len(entry_files),
        "load_references": refs,
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
