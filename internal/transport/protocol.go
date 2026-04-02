package transport

import (
	"encoding/json"
)

type Request struct {
	Op       string          `json:"op"`
	DeviceID string          `json:"device_id"`
	Mode     int             `json:"mode,omitempty"`
	Token    string          `json:"token,omitempty"`
	ReqID    string          `json:"req_id"`
	Data     json.RawMessage `json:"data,omitempty"`
}

type ResponseEnvelope struct {
	ReqID    string      `json:"req_id"`
	Response string      `json:"response"` // "200", "400", etc.
	Data     interface{} `json:"data"`
}

type GenericResponse struct {
	Type    string      `json:"type"`
	Status  string      `json:"status"` // "success", "error"
	Code    int         `json:"code"`   // 0 for success
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

func NewSuccessResponse(reqID string, resType string, data interface{}) *ResponseEnvelope {
	return &ResponseEnvelope{
		ReqID:    reqID,
		Response: "200",
		Data: GenericResponse{
			Type:    resType,
			Status:  "success",
			Code:    0,
			Message: "OK",
			Data:    data,
		},
	}
}

func NewErrorResponse(reqID string, code int, message string) *ResponseEnvelope {
	return &ResponseEnvelope{
		ReqID:    reqID,
		Response: "400",
		Data: GenericResponse{
			Type:    "generic_response",
			Status:  "error",
			Code:    code,
			Message: message,
		},
	}
}
