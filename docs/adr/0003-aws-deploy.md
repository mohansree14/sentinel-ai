# ADR 0003: AWS deployment shape

**Status:** Accepted, 2026-10-20

## Context
The deploy is a demo that runs for hours on new-account credits ($100), not a 24/7 service.
The biggest AWS line items for a small app are not compute: a NAT gateway (~$32/month) and an
Application Load Balancer (~$16/month) each cost more than the containers.

## Decision
- **ECS Fargate, one task, one container per service** (api, generator, detector, mcp, agent,
  redis, plus a one-shot ingest). Containers share the task's localhost, so no service
  discovery is needed. 1 vCPU / 3 GB.
- **RDS Postgres 17 (db.t4g.micro)** for pgvector: the one stateful piece worth managing.
  Redis runs in the task: its streams are a buffer, not a system of record.
- **Default VPC, public subnet, public IP, no NAT, no ALB.** The task's security group only
  admits `allowed_cidr` (the operator's IP) on port 8000; RDS only admits the task.
- **Secrets in SSM SecureString** (free), injected by ECS; never in the image or task env.
- **GitHub Actions deploys through OIDC**: a role scoped to this repo's `main`, allowed to push
  to one ECR repo and roll one service. No AWS keys stored in GitHub.
- **AWS Budget** alert at $5/month, created by the same Terraform.

## Consequences
- About $0.09/hour while up; `terraform destroy` returns it to $0.
- One task means no independent scaling and a short outage per deploy. That suits the
  detector (single consumer by design). The kind manifests show the scaled-out shape; on AWS
  it becomes one ECS service per container with Service Connect, ElastiCache and an ALB.
- The public IP changes on each deploy (`terraform output dashboard_ip_command`).
- Terraform state is local and contains the DB password and LLM key: gitignored. A shared
  setup would use an S3 backend with encryption and locking.
