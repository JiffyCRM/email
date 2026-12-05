package permission

const (
	// Wildcard grants every permission. Reserved for the bootstrap Owner role
	// in membership; never assignable through role/invitation APIs.
	Wildcard = "*"

	// Email service permissions (registered in the membership catalogue so
	// roles can reference them).
	EmailMailboxRead       = "email.mailbox.read"
	EmailMailboxManage     = "email.mailbox.manage"
	EmailMessageRead       = "email.message.read"
	EmailMessageSend       = "email.message.send"
	EmailTagManage         = "email.tag.manage"
	EmailAssociationManage = "email.association.manage"
	EmailSensitivityManage = "email.sensitivity.manage"
	EmailSensitiveRead     = "email.sensitive.read"
)
