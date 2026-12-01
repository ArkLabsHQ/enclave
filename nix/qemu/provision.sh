namespace=${ENCLAVE_NAMESPACE:?set ENCLAVE_NAMESPACE to the namespace baked into the EIF}
app=${ENCLAVE_APP_NAME:?set ENCLAVE_APP_NAME to the application name baked into the EIF}
params_dir=${ENCLAVE_QEMU_PARAMS_DIR:-}
endpoint=http://10.123.0.10:4566
root=/$namespace/$app/enclave
digest=$(printf '%s\0%s' "$namespace" "$app" | sha256sum | cut -c1-16)
cert_bucket=enclave-$digest-certificates
lease_bucket=enclave-$digest-leases
# The runtime derives this name itself; the account is the one MiniStack takes from the access key.
intent_bucket=enclave-000000000000-$digest-migration-intents

aws_request() {
  curl -fsS -o /dev/null --aws-sigv4 "aws:amz:us-east-1:$1" --user 000000000000:test "${@:2}"
}

put_parameter() {
  aws_request ssm "$endpoint/" \
    -H 'X-Amz-Target: AmazonSSM.PutParameter' \
    -H 'Content-Type: application/x-amz-json-1.1' \
    --data "$(jq -n --arg name "$1" --arg value "$2" '{Name: $name, Value: $value, Type: "String", Overwrite: true}')"
  echo "parameter $1"
}

curl -fsS -o /dev/null --retry 30 --retry-delay 1 --retry-all-errors "$endpoint/_ministack/health"

aws_request s3 -X PUT "$endpoint/$cert_bucket"
aws_request s3 -X PUT "$endpoint/$lease_bucket"
aws_request s3 -X PUT -H 'x-amz-bucket-object-lock-enabled: true' "$endpoint/$intent_bucket"
aws_request s3 -X PUT "$endpoint/$intent_bucket?versioning" \
  -H 'Content-Type: application/xml' \
  --data '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
echo "buckets $cert_bucket $lease_bucket $intent_bucket"

put_parameter "$root/CertBucketName" "$cert_bucket"
put_parameter "$root/LeaseBucketName" "$lease_bucket"
if [ -n "${ENCLAVE_FQDN:-}" ]; then
  put_parameter "$root/env/ENCLAVE_FQDN" "$ENCLAVE_FQDN"
fi
if [ -n "$params_dir" ]; then
  params_dir=${params_dir%/}
  while IFS= read -r -d '' file; do
    put_parameter "$root/${file#"$params_dir"/}" "$(cat "$file")"
  done < <(find "$params_dir" -type f -print0 | sort -z)
fi
