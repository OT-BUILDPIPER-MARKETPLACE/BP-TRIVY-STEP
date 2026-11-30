#!/bin/bash

source /opt/buildpiper/shell-functions/functions.sh
source /opt/buildpiper/shell-functions/mi-functions.sh
source /opt/buildpiper/shell-functions/log-functions.sh
source /opt/buildpiper/shell-functions/str-functions.sh
source /opt/buildpiper/shell-functions/file-functions.sh
source /opt/buildpiper/shell-functions/aws-functions.sh
source /opt/buildpiper/shell-functions/getDataFile.sh

git config --global --add safe.directory "$(pwd)"

CODEBASE_LOCATION="${WORKSPACE}/${CODEBASE_DIR}"

logInfoMessage "I'll do the scanning for $SCANNER"
logInfoMessage "I'll generate report at [${WORKSPACE}/${CODEBASE_DIR}]"

# Keep the existing default for non-image scanners. IMAGE uses all four
# severities by default. An explicit SCAN_SEVERITY still takes precedence.
if [[ "${SCANNER}" == "IMAGE" ]]; then
    export SCAN_SEVERITY="${SCAN_SEVERITY:-LOW,MEDIUM,HIGH,CRITICAL}"
else
    export SCAN_SEVERITY="${SCAN_SEVERITY:-HIGH,CRITICAL}"
fi

case ${SCANNER} in

  IMAGE)
    ./imageTrivyScanner.sh
    ;;

  FILESYSTEM)
    ./filesystemTrivyScanner.sh
    ;;

  SBOM_GEN_IMAGE)
    ./sbom-image-generate.sh
    ;;

  SBOM_GEN_FS)
    ./sbom-fs-generate.sh
    ;;

  SBOM_SCAN)
    ./trivy-sbom-scan.sh
    ;;

  *)
    logWarningMessage "Please check incompatible scanner passed!!!"
    generateOutput ${ACTIVITY_SUB_TASK_CODE} true "Please check incompatible scanner passed!!!"
    ;;
esac


