output "role_arn" {
  description = "ARN of the created role. Pass it to simple-change backfill --role-arn."
  value       = aws_iam_role.ingest.arn
}

output "role_name" {
  description = "Name of the created role."
  value       = aws_iam_role.ingest.name
}
