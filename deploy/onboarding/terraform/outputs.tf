output "role_arn" {
  description = "ARN of the created role. Paste this back into Simplified Security to finish onboarding."
  value       = aws_iam_role.ingest.arn
}

output "role_name" {
  description = "Name of the created role."
  value       = aws_iam_role.ingest.name
}
