output "alb_dns_name" {
  value = aws_lb.this.dns_name
}

output "alb_arn" {
  value = aws_lb.this.arn
}

output "certificate_arn" {
  value = aws_acm_certificate_validation.this.certificate_arn
}

output "security_group_id" {
  value = aws_security_group.alb.id
}
