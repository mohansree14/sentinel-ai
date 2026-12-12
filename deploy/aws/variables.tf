variable "region" {
  type    = string
  default = "eu-north-1" # Stockholm
}

variable "allowed_cidr" {
  description = "Who may open the dashboard, e.g. \"203.0.113.7/32\" (your IP). Never 0.0.0.0/0: it shows raw logs."
  type        = string
  validation {
    condition     = var.allowed_cidr != "0.0.0.0/0" && can(cidrhost(var.allowed_cidr, 0))
    error_message = "Use a specific CIDR such as your own IP with /32."
  }
}

variable "budget_email" {
  description = "Where AWS sends the budget alert."
  type        = string
}

variable "monthly_budget_usd" {
  type    = number
  default = 5
}

variable "llm_provider" {
  type    = string
  default = "nvidia"
  validation {
    condition     = contains(["anthropic", "nvidia"], var.llm_provider)
    error_message = "anthropic or nvidia."
  }
}

variable "llm_api_key" {
  description = "API key for llm_provider. Pass via TF_VAR_llm_api_key, never in a file."
  type        = string
  sensitive   = true
}

variable "github_repo" {
  description = "owner/name allowed to deploy through GitHub Actions OIDC."
  type        = string
  default     = "mohansree14/sentinel-ai"
}
