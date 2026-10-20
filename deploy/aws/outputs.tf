output "ecr_repository" {
  value = aws_ecr_repository.app.repository_url
}

output "deploy_role_arn" {
  description = "Set as the AWS_DEPLOY_ROLE_ARN repository variable in GitHub."
  value       = aws_iam_role.deploy.arn
}

output "dashboard_ip_command" {
  description = "The task gets a new public IP on each deploy; this prints the current one."
  value       = <<-EOT
    aws ec2 describe-network-interfaces --region ${var.region} --network-interface-ids $(aws ecs describe-tasks --region ${var.region} --cluster ${aws_ecs_cluster.main.name} --tasks $(aws ecs list-tasks --region ${var.region} --cluster ${aws_ecs_cluster.main.name} --query 'taskArns[0]' --output text) --query "tasks[0].attachments[0].details[?name=='networkInterfaceId'].value" --output text) --query 'NetworkInterfaces[0].Association.PublicIp' --output text
  EOT
}
