#!/bin/bash

source /opt/buildpiper/shell-functions/functions.sh
source /opt/buildpiper/shell-functions/mi-functions.sh
source /opt/buildpiper/shell-functions/log-functions.sh
source /opt/buildpiper/shell-functions/str-functions.sh
source /opt/buildpiper/shell-functions/file-functions.sh
source /opt/buildpiper/shell-functions/aws-functions.sh
source /opt/buildpiper/shell-functions/getDataFile.sh
source ./login.sh

if [ "$DEBUG" = true ]; then
    set -x
fi

logInfoMessage "============================"
logInfoMessage "Start Trivy Image scanning"
logInfoMessage "============================"

export application="${APPLICATION_NAME}"
export environment="$(getProjectEnv)"
export service="$(getServiceName)"
export organization="${ORGANIZATION}"
export source_key="${SOURCE_KEY}"
export report_file_path="${REPORT_FILE_PATH:-}"
export url_detail="${URL_DETAILS:-}"

MI_SERVER="${MI_SERVER:-${MI_SERVER_ADDRESS:-}}"
# Image MI requires all four severity counts; do not inherit a narrower job setting.
export SCAN_SEVERITY="LOW,MEDIUM,HIGH,CRITICAL"
REPORT_TYPE="${REPORT_TYPE:-json}"
# MI API requires column index 2 for medium and 3 for low.
# Force hybrid mode to prevent an older job template from selecting single mode.
MI_IMAGE_PAYLOAD_MODE="hybrid"
logInfoMessage "SCAN_SEVERITY=${SCAN_SEVERITY}, REPORT_TYPE=${REPORT_TYPE}, MI_IMAGE_PAYLOAD_MODE=${MI_IMAGE_PAYLOAD_MODE}"

# Image-only sender: the shared sendMIData overwrites global STATUS and
# does not reliably return failure. Keep shared helpers unchanged.
sendImageMIData() {
    local data_file="$1" server="$2" response http_code body
    if ! response=$(curl -sS --connect-timeout 15 --max-time 120 \
        -X POST -H 'Content-Type: application/json' \
        --data-binary "@${data_file}" -w '\n%{http_code}' \
        "${server%/}/api/v1/maturity_dashboard/maturity_metrices/"); then
        logErrorMessage "MI HTTP request failed for ${source_key}"
        return 1
    fi
    http_code="${response##*$'\n'}"
    body="${response%$'\n'*}"
    logInfoMessage "MI HTTP Status: ${http_code} (source_key=${source_key})"
    printf '%s\n' "Response: ${body}"
    [[ "$http_code" =~ ^2[0-9][0-9]$ ]]
}

# Use plural url_details, as in the earlier MI API payload. Preserve URL_DETAILS as a string.
# jq escapes quotes/newlines without changing the metadata after JSON decoding.
createWorkspaceMIPayload() {
    local payload_file="$1" raw_path="${REPORT_FILE_PATH:-null}"
    local path_json
    if ! path_json=$(jq -cs 'if length == 1 then .[0] else error("expected one JSON value") end' <<< "$raw_path" 2>/dev/null); then
        path_json=$(jq -cn --arg p "$raw_path" '$p') || return 1
    fi
    jq -n --arg application "$application" --arg environment "$environment" \
        --arg service "$service" --arg organization "$organization" \
        --arg source_key "$source_key" --arg report_data "$base64EncodedResponse" \
        --argjson report_file_path "$path_json" --arg url_detail "$url_detail" \
        '{application:$application,environment:$environment,service:$service,organization:$organization,
          source_key:$source_key,report_data:$report_data,report_file_path:$report_file_path,url_details:$url_detail}' \
        > "$payload_file"
}

logWorkspaceMetadata() {
    if [[ -z "${url_detail//[[:space:]]/}" || "$url_detail" == null || "$url_detail" == None || "$url_detail" == '{}' ]]; then
        logWarningMessage "URL_DETAILS is missing; MI workspace link may not be available."
    else
        logInfoMessage "MI workspace metadata supplied (GLOBAL_TASK_ID=${GLOBAL_TASK_ID:-NOT_SET}); sending as url_details."
    fi
}


cd "${WORKSPACE}/${CODEBASE_DIR}" || exit 1
mkdir -p reports || exit 1
sleep "${SLEEP_DURATION:-0}"

STATUS=0
SCAN_OK=false
JSON_REPORT="reports/trivy-img-results.json"
HORIZONTAL_CSV="reports/trivy_image.csv"
MI_CSV="reports/trivy_mi.csv"
MI_REPORT="reports/trivy-mi-results.json"
# Prevent stale reports from being published if the current scan fails.
rm -f "$JSON_REPORT" "$HORIZONTAL_CSV" "$MI_CSV" "$MI_REPORT" \
    reports/trivy-img-results.html reports/trivy_image_{critical,high,medium,low}.csv trivy.mi || exit 1

if [ -z "$IMAGE_NAME" ] || [ -z "$IMAGE_TAG" ]; then
    logInfoMessage "Resolving image name/tag from BP data"
    IMAGE_NAME=$(getImageName)
    IMAGE_TAG=$(getImageTag)
fi

if [ -z "$IMAGE_NAME" ] || [ -z "$IMAGE_TAG" ]; then
    logErrorMessage "Image name/tag is not available in BP data."
    STATUS=1
elif ! docker image inspect "${IMAGE_NAME}:${IMAGE_TAG}" >/dev/null 2>&1; then
    logWarningMessage "Image not found locally. Pulling ${IMAGE_NAME}:${IMAGE_TAG}"
    # A failed registry login may still allow a pull from a public registry.
    login_all_registries || logWarningMessage "Registry login failed; attempting image pull."
    if docker pull "${IMAGE_NAME}:${IMAGE_TAG}"; then
        logInfoMessage "Image successfully pulled: ${IMAGE_NAME}:${IMAGE_TAG}"
    else
        logErrorMessage "Failed to pull image: ${IMAGE_NAME}:${IMAGE_TAG}"
        STATUS=1
    fi
else
    logInfoMessage "Image found locally: ${IMAGE_NAME}:${IMAGE_TAG}"
fi

case "$REPORT_TYPE" in
    json|html|both) ;;
    *) logErrorMessage "Invalid REPORT_TYPE. Supported: json, html, both"; STATUS=1 ;;
esac

# Always use one authoritative JSON report for the log counts, CSV and MI.
# Explicitly use exit code 0 for findings; nonzero indicates scan execution failure.
if [[ "$STATUS" -eq 0 ]]; then
    logInfoMessage "Scanning ${IMAGE_NAME}:${IMAGE_TAG} for ${SCAN_SEVERITY}"
    if trivy image -q --severity "${SCAN_SEVERITY}" --exit-code 0 \
        --format json -o "$JSON_REPORT" "${IMAGE_NAME}:${IMAGE_TAG}"; then
        if [[ -s "$JSON_REPORT" ]] && jq -e 'type == "object" and ((.Results == null) or (.Results | type == "array"))' "$JSON_REPORT" >/dev/null; then
            SCAN_OK=true
        else
            logErrorMessage "Trivy JSON report is missing or invalid."
            STATUS=1
        fi
    else
        logErrorMessage "Trivy image scan failed."
        STATUS=1
    fi
fi

if [[ "$SCAN_OK" == true ]]; then
    # Count vulnerability records, not unique CVE IDs, as in the original script.
    if COUNTS=$(jq -r '
        [.Results[]? | .Vulnerabilities[]?] as $v |
        [($v | map(select(.Severity == "CRITICAL")) | length),
         ($v | map(select(.Severity == "HIGH")) | length),
         ($v | map(select(.Severity == "MEDIUM")) | length),
         ($v | map(select(.Severity == "LOW")) | length)] | @tsv
        ' "$JSON_REPORT") && read -r CRITICAL HIGH MEDIUM LOW <<< "$COUNTS" &&
        [[ "$CRITICAL" =~ ^[0-9]+$ && "$HIGH" =~ ^[0-9]+$ && "$MEDIUM" =~ ^[0-9]+$ && "$LOW" =~ ^[0-9]+$ ]]; then
        logInfoMessage "Image vulnerabilities -> CRITICAL=${CRITICAL}, HIGH=${HIGH}, MEDIUM=${MEDIUM}, LOW=${LOW}"
    else
        logErrorMessage "Could not extract vulnerability counts from JSON report."
        SCAN_OK=false
        STATUS=1
    fi
fi

if [[ "$SCAN_OK" == true ]]; then
    # Preserve existing CSV column names (including their capitalization).
    if ! printf 'Critical,High,medium,low\n%s,%s,%s,%s\n' "$CRITICAL" "$HIGH" "$MEDIUM" "$LOW" > "$MI_CSV" ||
       ! jq -n --argjson critical "$CRITICAL" --argjson high "$HIGH" \
          --argjson medium "$MEDIUM" --argjson low "$LOW" \
          '{Critical:$critical,High:$high,medium:$medium,low:$low}' > "$MI_REPORT"; then
        logErrorMessage "Unable to create MI summary files."
        SCAN_OK=false
        STATUS=1
    fi
fi

if [[ "$SCAN_OK" == true && ( "$REPORT_TYPE" == json || "$REPORT_TYPE" == both ) ]]; then
    if ! jq -r '
        ["Library","CVE_ID","Severity","InstalledVersion","FixedVersion","Title"],
        (.Results[]? | .Vulnerabilities[]? |
          [(.PkgName // "N/A"), (.VulnerabilityID // "N/A"), (.Severity // "N/A"),
           (.InstalledVersion // "N/A"), (.FixedVersion // "N/A"), (.Title // "N/A")]) | @csv
        ' "$JSON_REPORT" > "$HORIZONTAL_CSV"; then
        logErrorMessage "Could not create detailed vulnerability CSV."
        STATUS=1
    else
        logInfoMessage "Generated horizontal CVE CSV: ${HORIZONTAL_CSV}"
    fi
fi

# Preserve the original HTML-only validation behavior (exit 1 on findings).
# The original 'both' branch effectively ran JSON only; now it also creates HTML.
if [[ "$SCAN_OK" == true && ( "$REPORT_TYPE" == html || "$REPORT_TYPE" == both ) ]]; then
    read -r -a format_args <<< "${FORMAT_ARG:---format template --template @/contrib/html.tpl}"
    # The legacy Dockerfile points outside reports/; normalize its default.
    case "${OUTPUT_ARG:-}" in
        ''|'-o trivy-img-results.html') output_args=(-o reports/trivy-img-results.html) ;;
        *) read -r -a output_args <<< "$OUTPUT_ARG" ;;
    esac
    HTML_EXIT_CODE=0
    [[ "$REPORT_TYPE" == html ]] && HTML_EXIT_CODE=1
    if ! trivy image -q --severity "$SCAN_SEVERITY" --exit-code "$HTML_EXIT_CODE" \
        "${format_args[@]}" "${output_args[@]}" "${IMAGE_NAME}:${IMAGE_TAG}"; then
        logErrorMessage "HTML scan/report returned a nonzero status."
        STATUS=1
    fi
fi

if [[ -n "$MI_SERVER" && "$SCAN_OK" == true ]]; then
    MI_SEND_STATUS=0
    logWorkspaceMetadata
    logInfoMessage "Displaying MI severity counts: ${MI_CSV}"
    python3 /opt/buildpiper/shell-functions/print_table.py "$MI_CSV" || cat "$MI_CSV"

    metrics=(trivy_image_critical trivy_image_high trivy_image_medium trivy_image_low)
    export base64EncodedResponse
    for metric in "${metrics[@]}"; do
        case "$metric" in
            trivy_image_critical) HEADER=Critical; COUNT="$CRITICAL"; SEVERITY=CRITICAL ;;
            trivy_image_high)     HEADER=High;     COUNT="$HIGH";     SEVERITY=HIGH ;;
            trivy_image_medium)   HEADER=medium;   COUNT="$MEDIUM";   SEVERITY=MEDIUM ;;
            trivy_image_low)      HEADER=low;      COUNT="$LOW";      SEVERITY=LOW ;;
        esac
        # Do not report zero for a severity that was never scanned.
        if [[ ",${SCAN_SEVERITY^^}," != *",${SEVERITY},"* ]]; then
            logWarningMessage "Skipping ${metric}: ${SEVERITY} was not included in SCAN_SEVERITY."
            continue
        fi

        METRIC_CSV="reports/${metric}.csv"
        if ! printf '%s\n%s\n' "$HEADER" "$COUNT" > "$METRIC_CSV"; then
            MI_SEND_STATUS=1
            continue
        fi
        case "$MI_IMAGE_PAYLOAD_MODE" in
            hybrid)
                case "$metric" in
                    trivy_image_medium|trivy_image_low) PAYLOAD_CSV="$MI_CSV" ;;
                    *) PAYLOAD_CSV="$METRIC_CSV" ;;
                esac
                ;;
            single) PAYLOAD_CSV="$METRIC_CSV" ;;
            combined) PAYLOAD_CSV="$MI_CSV" ;;
            *) logErrorMessage "Invalid MI_IMAGE_PAYLOAD_MODE: ${MI_IMAGE_PAYLOAD_MODE}"; MI_SEND_STATUS=1; break ;;
        esac

        export source_key="$metric"
        if ! base64EncodedResponse=$(encodeFileContent "$PAYLOAD_CSV" | tr -d '\r\n') || [[ -z "$base64EncodedResponse" ]]; then
            logErrorMessage "Could not encode ${metric} payload."
            MI_SEND_STATUS=1
            continue
        fi

        # Remove the previous payload so a failed template generation cannot resend it.
        rm -f trivy.mi
        if ! createWorkspaceMIPayload trivy.mi ||
            ! jq -e --arg key "$metric" --arg meta "$url_detail" '.source_key == $key and (.report_data | type == "string") and .url_details == $meta' trivy.mi >/dev/null; then
            logErrorMessage "Invalid MI JSON or source_key for ${metric}."
            MI_SEND_STATUS=1
            continue
        fi
        if ! DECODED=$(jq -r '.report_data' trivy.mi | base64 -d) ||
            [[ "$DECODED" != "$(cat "$PAYLOAD_CSV")" ]]; then
            logErrorMessage "MI payload verification failed for ${metric}."
            MI_SEND_STATUS=1
            continue
        fi

        logInfoMessage "MI payload verified: source_key=${metric}, ${SEVERITY}=${COUNT}"
        printf '%s\n' "$DECODED"
        logInfoMessage "MI CSV selected: ${PAYLOAD_CSV}"
        if [[ -z "${url_detail//[[:space:]]/}" || "$url_detail" == null || "$url_detail" == None || "$url_detail" == '{}' ]]; then
            logWarningMessage "Workspace metadata empty for ${metric}; metrics will still be sent."
        else
            logInfoMessage "MI workspace field url_details verified for ${metric}"
        fi
        jq -c '{source_key, url_details, report_file_path}' trivy.mi
        if ! sendImageMIData trivy.mi "$MI_SERVER"; then
            logErrorMessage "Failed to push data for ${metric} to MI server"
            MI_SEND_STATUS=1
        else
            logInfoMessage "Successfully sent data for ${metric}"
        fi
    done
    if [[ "$MI_SEND_STATUS" -eq 0 ]]; then
        logInfoMessage "All selected MI metrics sent successfully."
    else
        logWarningMessage "Some MI metrics failed to send. Scan status is unchanged."
    fi
elif [[ -z "$MI_SERVER" ]]; then
    logWarningMessage "MI_SERVER and MI_SERVER_ADDRESS not set; skipping MI data."
else
    logWarningMessage "Skipping MI data because the scan report is not valid."
fi

# Copy after MI files have been generated, so they are available in the BP UI.
if [[ -n "${GLOBAL_TASK_ID:-}" ]]; then
    if mkdir -p "/bp/execution_dir/${GLOBAL_TASK_ID}/" &&
        cp -rf reports/. "/bp/execution_dir/${GLOBAL_TASK_ID}/"; then
        logInfoMessage "Copied reports to /bp/execution_dir/${GLOBAL_TASK_ID}/"
    else
        logWarningMessage "Failed to copy reports to the execution directory."
    fi
else
    logWarningMessage "GLOBAL_TASK_ID not set; skipping UI copy."
fi

# Keep original FAILURE/WARNING policy; MI publishing must not overwrite STATUS.
if [[ "$STATUS" -eq 0 ]]; then
    logInfoMessage "Congratulations! Trivy scan succeeded!"
    generateOutput "${ACTIVITY_SUB_TASK_CODE}" true "Congratulations! Trivy scan succeeded!"
elif [[ "$VALIDATION_FAILURE_ACTION" == FAILURE ]]; then
    logErrorMessage "Trivy scan failed!"
    generateOutput "${ACTIVITY_SUB_TASK_CODE}" false "Trivy scan failed!"
    exit 1
else
    logWarningMessage "Trivy scan failed!"
    generateOutput "${ACTIVITY_SUB_TASK_CODE}" true "Trivy scan failed!"
fi
