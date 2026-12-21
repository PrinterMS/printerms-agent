package proto

import "testing"

func TestCommandDeliveryHealthValidation(t *testing.T) {
	for _, health := range []AgentHealth{
		{CommandDeliveryProtocol: -1},
		{CommandDeliveryProtocol: 2},
		{CommandDeliveryAck: "0123456789abcdef0123456789abcdef"},
		{CommandDeliveryProtocol: 1, CommandDeliveryAck: "not-a-receipt"},
		{CommandDeliveryProtocol: 1, CommandDeliveryAck: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
	} {
		if err := validateAgentHealth(&health); err == nil {
			t.Fatalf("invalid delivery health accepted: %+v", health)
		}
	}
	for _, health := range []AgentHealth{{}, {CommandDeliveryProtocol: 1}, {CommandDeliveryProtocol: 1, CommandDeliveryAck: "0123456789abcdef0123456789abcdef"}} {
		if err := validateAgentHealth(&health); err != nil {
			t.Fatalf("valid delivery health rejected: %+v %v", health, err)
		}
	}
}
