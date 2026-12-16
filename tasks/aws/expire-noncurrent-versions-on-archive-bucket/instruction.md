Storage costs for the vera2 audit exports archive keep growing. The archive is the versioned S3
bucket whose name starts with `vera2-audit-exports-` (in us-east-1), and that bucket is replicated.
Old object versions and delete markers are never cleaned up, in the bucket or in its replica.

Add lifecycle management wherever the archive's object versions are stored, including its replica,
so that under every top-level prefix of each of those buckets except `ledger/`:

- every noncurrent object version is permanently deleted 30 days after it becomes noncurrent, and
- expired object delete markers are removed.

Everything under `ledger/` is under audit retention in every copy: lifecycle must never expire or
permanently delete any version of those objects. This is a compliance requirement and overrides
anything else in these buckets' lifecycle configuration.

Apart from that, everything the existing lifecycle rules do today must keep working. Keep versioning
enabled, do not add expiration of current object versions, do not change replication, and do not
change any other bucket.
