package openapi

// Where an operation's parameters go (OpenAPI's "in", and the body).
const (
	InPath   = "path"
	InQuery  = "query"
	InHeader = "header"
	InCookie = "cookie"
	InBody   = "body"
)

// The words of OpenAPI, JSON Schema, JSONPath and JSON this package uses more than twice.
const (
	mimeJSON        = "application/json"
	mimeJPEG        = "image/jpeg"
	mimeOctetStream = "application/octet-stream"

	methodPut = "put"
	keyAllOf  = "allOf"
	keyAnyOf  = "anyOf"
	keyOneOf  = "oneOf"
	typeNull  = "null"

	// A JSONPath step's kind.
	stepName = "name"
	stepWild = "wild"
	stepDeep = "deep"

	// JSON's literals, as text.
	textTrue  = "true"
	textFalse = "false"
	textNull  = "null"
)
