# NOTE: awroble3; AI use: GEMINI assisted in using requests library for automation part/bug fix associated with my requests usage

import argparse
import json
import time
from copy import deepcopy
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests

SKIP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
}


def load_har(har_path: str) -> list[dict]:
    """Extract the data we need from the HAR file provided for requests"""
    with open(har_path, "r", encoding="utf-8") as f:
        har_data = json.load(f)

    entries = har_data.get("log", {}).get("entries", [])
    templates = []

    for idx, entry in enumerate(entries):
        req = entry.get("request", {})
        method = req.get("method", "GET").upper()
        raw_url = req.get("url", "")
        if not raw_url:
            continue

        parsed = urlparse(raw_url)
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))

        # headers to use on reqs later
        headers = {}
        for h in req.get("headers", []):
            name = h.get("name", "")
            # SKIP_HEADERS avoids parsing headers that aren't really needed for the tool, nor give us info related to the endpoitns
            if name and name.lower() not in SKIP_HEADERS:
                headers[name] = h.get("value", "")

        post_data = req.get("postData", {})
        mime_type = post_data.get("mimeType", "")
        raw_text = post_data.get("text", "")

        json_body = None
        form_params = None

        if "application/json" in mime_type and raw_text:
            try:
                json_body = json.loads(raw_text)
            except json.JSONDecodeError:
                pass
        elif "application/x-www-form-urlencoded" in mime_type:
            if post_data.get("params"):
                form_params = {
                    p["name"]: p.get("value", "")
                    for p in post_data["params"]
                    if "name" in p
                }
            elif raw_text:
                form_params = dict(parse_qsl(raw_text, keep_blank_values=True))

        templates.append(
            {
                "id": idx,
                "method": method,
                "parsed_url": parsed,
                "query_params": query_params,
                "headers": headers,
                "json_body": json_body,
                "form_params": form_params,
                "raw_body": raw_text,
                "baseline_status": entry.get("response", {}).get("status"),
                "baseline_size": len(
                    entry.get("response", {}).get("content", {}).get("text", "")
                ),
            }
        )

    return templates


def load_payloads(payload_path: str) -> list[str]:
    """
    The fuzz payload file should be a text file in which every line
    represents a unique payload. Ignore blank lines. 
    """
    with open(payload_path, "r", encoding="utf-8") as f:
        return [line.rstrip("\r\n") for line in f if line.strip()]


def build_url_with_query(parsed_url, query_dict: dict) -> str:
    new_query = urlencode(query_dict, doseq=True)
    return urlunparse(parsed_url._replace(query=new_query))


def mutate_json_leaf(obj, payload: str, path: str = ""):
    """Yield (path, mutated_copy) for leaf vals in the JSON object"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            next_path = f"{path}.{k}" if path else k
            if isinstance(v, (dict, list)):
                for sub_path, mutated_sub in mutate_json_leaf(v, payload, next_path):
                    copy_obj = deepcopy(obj)
                    copy_obj[k] = mutated_sub
                    yield sub_path, copy_obj
            else:
                copy_obj = deepcopy(obj)
                copy_obj[k] = payload
                yield next_path, copy_obj
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            next_path = f"{path}[{i}]"
            if isinstance(item, (dict, list)):
                for sub_path, mutated_sub in mutate_json_leaf(item, payload, next_path):
                    copy_list = deepcopy(obj)
                    copy_list[i] = mutated_sub
                    yield sub_path, copy_list
            else:
                copy_list = deepcopy(obj)
                copy_list[i] = payload
                yield next_path, copy_list


def generate_mutations(template: dict, payload: str):
    """Yield (location, param_name, url, kwargs) for each injectable input"""
    base_headers = deepcopy(template["headers"])

    # Query params
    for key in template["query_params"]:
        q = deepcopy(template["query_params"])
        q[key] = payload
        url = build_url_with_query(template["parsed_url"], q)
        yield (
            "query",
            key,
            url,
            {"method": template["method"], "headers": base_headers},
        )

    # Body params
    if isinstance(template["form_params"], dict):
        url = template["parsed_url"].geturl()
        for key in template["form_params"]:
            form = deepcopy(template["form_params"])
            form[key] = payload
            yield (
                "form",
                key,
                url,
                {"method": template["method"], "headers": base_headers, "data": form},
            )

    # JSON body fields
    if template["json_body"] is not None:
        url = template["parsed_url"].geturl()
        for json_path, mutated_json in mutate_json_leaf(template["json_body"], payload):
            yield (
                "json",
                json_path,
                url,
                {
                    "method": template["method"],
                    "headers": base_headers,
                    "json": mutated_json,
                },
            )


def evaluate_response(
    resp: requests.Response | None,
    error: str | None,
    payload: str,
    baseline_status: int | None,
    baseline_size: int,
) -> list[str]:
    """Returns list of anomaly flags for the given test case"""
    findings = []
    if error:
        findings.append(f"REQUEST_ERROR: {error}")
        return findings

    status = resp.status_code
    body_text = resp.text or ""
    resp_size = len(body_text)

    if status >= 500:
        findings.append(f"SERVER_ERROR_5XX ({status})")
    if baseline_status and status != baseline_status and status not in (400, 401, 403, 404):
        findings.append(f"STATUS_CHANGE ({baseline_status} -> {status})")
    if baseline_size > 0 and abs(resp_size - baseline_size) > max(500, int(baseline_size * 0.5)):
        findings.append(f"SIZE_SHIFT ({baseline_size} -> {resp_size} bytes)")
    if len(payload) >= 4 and payload in body_text:
        findings.append("PAYLOAD_REFLECTED")

    return findings


def run_fuzzer(
    har_path: str,
    payload_path: str,
    allowed_hosts: set[str],
    delay: float = 0.1,
    timeout: float = 8.0,
) -> dict:
    """Effectively the main logic/runner of the code, from main"""
    templates = load_har(har_path)
    payloads = load_payloads(payload_path)
    session = requests.Session()
    results = []

    for tpl in templates:
        host = tpl["parsed_url"].hostname
        # used this to isolate localhost on testing against juice shop as to not accidentally fuzz another site without permission
        if allowed_hosts and host not in allowed_hosts:
            continue

        for payload in payloads:
            for loc, param, url, req_kwargs in generate_mutations(tpl, payload):
                resp = None
                err_msg = None
                elapsed_ms = None
                start = time.perf_counter()

                try:
                    resp = session.request(url=url, timeout=timeout, **req_kwargs)
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                except requests.RequestException as exc:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    err_msg = str(exc)

                findings = evaluate_response(
                    resp=resp,
                    error=err_msg,
                    payload=payload,
                    baseline_status=tpl["baseline_status"],
                    baseline_size=tpl["baseline_size"],
                )

                if findings:
                    results.append(
                        {
                            "method": tpl["method"],
                            "url": url,
                            "location": loc,
                            "parameter": param,
                            "payload": payload,
                            "status_code": resp.status_code if resp is not None else None,
                            "elapsed_ms": elapsed_ms,
                            "findings": findings,
                        }
                    )

                if delay > 0:
                    time.sleep(delay)

    return {
        "har_file": har_path,
        "payload_file": payload_path,
        "total_anomalies": len(results),
        "anomalies": results,
    }


def main():
    parser = argparse.ArgumentParser(description="HAR-based Web API Fuzzer - AdvancedWebSec")
    parser.add_argument("--har", required=True, help="Path to input HAR file")
    parser.add_argument("--payloads", required=True, help="Path to fuzz payload file")
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="Restrict fuzzing to specific hostname (for testing against locally-hosted sites like juice-shop, isolate localhost here)",
    )
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between requests (seconds)") # don't really need to touch unless getting weird latency issues
    parser.add_argument("--timeout", type=float, default=8.0, help="Request timeout (seconds)") # don't really need to touch unless having performance issues
    parser.add_argument("--out", default="fuzz_report.json", help="Output report JSON path")
    args = parser.parse_args()

    report = run_fuzzer(
        har_path=args.har,
        payload_path=args.payloads,
        allowed_hosts=set(args.allow_host),
        delay=args.delay,
        timeout=args.timeout,
    )

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Done. Found {report['total_anomalies']} anomalies. Saved to {args.out}")


if __name__ == "__main__":
    main()