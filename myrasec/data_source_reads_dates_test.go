package myrasec

import (
	"maps"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// dataSourceReadDateless is a form of a row that lacks dates. api holds the paths of the
// dates the row of the API comes without, state the paths of the dates that are empty in
// the row of the state for it. A path leads through nested objects. In a list it applies
// to every element.
type dataSourceReadDateless struct {
	name  string
	api   [][]string
	state [][]string
}

// dataSourceReadWithout returns the form of a row without the passed dates. They have the
// same name in the API and in the state.
func dataSourceReadWithout(dates ...string) dataSourceReadDateless {
	dateless := dataSourceReadDateless{name: "without " + strings.Join(dates, " and ")}
	for _, date := range dates {
		dateless.api = append(dateless.api, []string{date})
		dateless.state = append(dateless.state, []string{date})
	}

	return dateless
}

// dataSourceReadWithoutIn returns the form of a row whose nested objects come without the
// passed dates. object is the name of the nested objects in the API, attribute their name
// in the state.
func dataSourceReadWithoutIn(object, attribute string, dates ...string) dataSourceReadDateless {
	dateless := dataSourceReadDateless{name: attribute + " without " + strings.Join(dates, " and ")}
	for _, date := range dates {
		dateless.api = append(dateless.api, []string{object, date})
		dateless.state = append(dateless.state, []string{attribute, date})
	}

	return dateless
}

// dataSourceReadChange returns a copy of the value in which change was called for every
// object the path leads to, with the last element of the path as the name of the attribute.
func dataSourceReadChange(value any, path []string, change func(object map[string]any, name string)) any {
	switch v := value.(type) {
	case []any:
		list := make([]any, len(v))
		for i := range v {
			list[i] = dataSourceReadChange(v[i], path, change)
		}
		return list
	case map[string]any:
		object := maps.Clone(v)
		if len(path) == 1 {
			change(object, path[0])
		} else {
			object[path[0]] = dataSourceReadChange(v[path[0]], path[1:], change)
		}
		return object
	}

	return value
}

// dataSourceReadDateCases returns the cases of the data sources with dates that are not
// part of dataSourceReadCases. Each holds one row and runs in
// TestDataSourceReadRowsWithoutDates only.
func dataSourceReadDateCases() []dataSourceReadCase {
	const (
		createdAPI, created   = dataSourceReadCreatedAPI, dataSourceReadCreated
		modifiedAPI, modified = dataSourceReadModifiedAPI, dataSourceReadModified
	)
	// The dates of a nested object differ from the dates of its row to tell them apart.
	const (
		nestedCreatedAPI, nestedCreated   = "2026-11-05T10:00:00+0100", "2026-11-05T10:00:00+01:00"
		nestedModifiedAPI, nestedModified = "2026-11-06T11:15:00+0100", "2026-11-06T11:15:00+01:00"
	)
	filter := dataSourceReadFilter

	dateless := []dataSourceReadDateless{
		dataSourceReadWithout("created"), dataSourceReadWithout("modified"), dataSourceReadWithout("created", "modified"),
	}

	wafRule := map[string]any{
		"id": 3001, "uuid": "0d7f6a52-1c3b-4e8f-9a2d-5b6c7d8e9f00", "name": "admin area", "description": "blocks the admin area",
		"direction": "in", "logIdentifier": "admin-area", "sort": 4, "sync": true, "processNext": true, "enabled": true,
		"expireDate": "2027-01-01T00:00:00+0100",
		"conditions": []any{map[string]any{
			"name": "url", "matchingType": "PREFIX", "alias": "Path", "key": "path", "value": "/admin", "category": "REQUEST",
			"availablePhases": 1, "forceCustomValues": true,
		}},
		"actions": []any{map[string]any{
			"name": "Add header", "type": "add_header", "customKey": "X-Example", "value": "blocked", "availablePhases": 3, "forceCustomValues": 2,
		}},
		"created": createdAPI, "modified": modifiedAPI,
	}
	wafRuleWant := map[string]any{
		"id": 3001, "uuid": "0d7f6a52-1c3b-4e8f-9a2d-5b6c7d8e9f00", "name": "admin area", "description": "blocks the admin area",
		"direction": "in", "log_identifier": "admin-area", "sort": 4, "sync": true, "process_next": true, "enabled": true,
		"expire_date": "2027-01-01T00:00:00+01:00",
		"conditions": []any{map[string]any{
			"name": "url", "matching_type": "PREFIX", "alias": "Path", "key": "path", "value": "/admin", "category": "REQUEST",
			"available_phases": 1, "force_custom_values": true,
		}},
		"actions": []any{map[string]any{
			"name": "Add header", "type": "add_header", "custom_key": "X-Example", "value": "blocked", "available_phases": 3, "force_custom_values": true,
		}},
		"created": created, "modified": modified,
	}
	// with returns a copy of the row with further attributes
	with := func(row map[string]any, more map[string]any) map[string]any {
		row = maps.Clone(row)
		maps.Copy(row, more)
		return row
	}

	return []dataSourceReadCase{
		{
			name:      "myrasec_domains",
			resource:  dataSourceMyrasecDomains,
			config:    filter(map[string]any{"name": "example.com"}),
			path:      "/domains",
			query:     map[string]string{"search": "example.com"},
			paged:     true,
			attribute: "domains",
			rows: []map[string]any{{
				"id": 17, "name": "example.com", "autoUpdate": true, "environment": "test", "template": "landing", "verified": true,
				"reversed": true, "paused": true, "created": createdAPI, "modified": modifiedAPI,
			}},
			want: []map[string]any{{
				"id": 17, "name": "example.com", "auto_update": true, "environment": "test", "template": "landing", "verified": true,
				"reversed": true, "paused": true, "paused_until": "", "created": created, "modified": modified,
			}},
			withoutDates: dateless[:2],
		},
		{
			name:     "myrasec_dns_records",
			resource: dataSourceMyrasecDNSRecords,
			config:   filter(map[string]any{"domain_name": "example.com"}),
			lookup:   dataSourceReadDomainLookup,
			path:     "/domain/17/dns-records",
			query:    map[string]string{"loadbalancer": "true"},
			paged:    true,
			// The records keep the order of the endpoint.
			endpointOrder: true,
			attribute:     "records",
			rows: []map[string]any{{
				"id": 2001, "name": "www.example.com", "value": "192.0.2.10", "recordType": "A", "ttl": 300, "active": true, "enabled": true,
				"comment": "web server", "endpoints": map[string]any{"ipv4": []string{"198.51.100.2", "198.51.100.1"}},
				"upstreamOptions": map[string]any{
					"id": 2101, "backup": true, "down": false, "failTimeout": "30", "maxFails": 3, "weight": 5,
					"created": nestedCreatedAPI, "modified": nestedModifiedAPI,
				},
				"created": createdAPI, "modified": modifiedAPI,
			}},
			want: []map[string]any{{
				"id": 2001, "name": "www.example.com", "value": "192.0.2.10", "record_type": "A", "ttl": 300, "active": true, "enabled": true,
				"paused": false, "comment": "web server", "alternative_cname": "", "alternative_cname_dnssec": "", "priority": 0, "port": 0,
				"weight": 0, "caa_tag": "", "caa_flags": 0, "encryption": 0, "hash_type": 0, "identificationnumber": 0,
				"endpoints_ipv4": []any{"198.51.100.1", "198.51.100.2"}, "endpoints_ipv6": []any{},
				"upstream_options": []any{map[string]any{
					"upstream_id": 2101, "backup": true, "down": false, "fail_timeout": "30", "max_fails": 3, "weight": 5,
					"created": nestedCreated, "modified": nestedModified,
				}},
				"created": created, "modified": modified,
			}},
			withoutDates: []dataSourceReadDateless{
				dateless[0], dateless[1],
				dataSourceReadWithoutIn("upstreamOptions", "upstream_options", "created"),
				dataSourceReadWithoutIn("upstreamOptions", "upstream_options", "modified"),
				dataSourceReadWithoutIn("upstreamOptions", "upstream_options", "created", "modified"),
			},
		},
		{
			name:     "myrasec_tags",
			resource: dataSourceMyrasecTags,
			config:   filter(map[string]any{}),
			// The tags are read one by one after their list. The stand-in lists the tag 7
			// and the route of the case is the one of this tag.
			lookup:    dataSourceReadLookup{requests: []string{dataSourceReadListRequest("/tags", nil, 1)}},
			path:      "/tags/7",
			attribute: "tags",
			rows: []map[string]any{{
				"id": 7, "name": "cache", "type": "CACHE", "sort": 2, "global": true, "comment": "static content",
				"assignments": []any{
					// The assignment of a domain has a title only. The one of a subdomain
					// also holds the name of the subdomain with its trailing dot.
					map[string]any{
						"id": 71, "type": "DOMAIN", "title": "example.com",
						"created": nestedCreatedAPI, "modified": nestedModifiedAPI,
					},
					map[string]any{
						"id": 72, "type": "SUBDOMAIN", "title": "www.example.org", "subDomainName": "www.example.org.",
						"created": nestedCreatedAPI, "modified": nestedModifiedAPI,
					},
				},
				"created": createdAPI, "modified": modifiedAPI,
			}},
			want: []map[string]any{{
				"id": 7, "name": "cache", "type": "CACHE", "sort": 2, "global": true, "comment": "static content",
				"assignments": []any{
					map[string]any{
						"id": 71, "type": "DOMAIN", "title": "example.com", "subdomain_name": "",
						"created": nestedCreated, "modified": nestedModified,
					},
					map[string]any{
						"id": 72, "type": "SUBDOMAIN", "title": "www.example.org", "subdomain_name": "www.example.org.",
						"created": nestedCreated, "modified": nestedModified,
					},
				},
				"created": created, "modified": modified,
			}},
			withoutDates: []dataSourceReadDateless{
				dateless[0], dateless[1], dateless[2],
				dataSourceReadWithoutIn("assignments", "assignments", "created"),
				dataSourceReadWithoutIn("assignments", "assignments", "modified"),
				dataSourceReadWithoutIn("assignments", "assignments", "created", "modified"),
			},
		},
		{
			name:         "myrasec_waf_rules",
			resource:     dataSourceMyrasecWAFRules,
			config:       filter(map[string]any{"subdomain_name": "www.example.com"}),
			lookup:       dataSourceReadSubdomainLookup,
			path:         "/domain/17/waf-rules",
			query:        map[string]string{"subDomain": "www.example.com."},
			paged:        true,
			attribute:    "waf_rules",
			rows:         []map[string]any{with(wafRule, map[string]any{"ruleType": "domain", "subDomainName": "www.example.com."})},
			want:         []map[string]any{with(wafRuleWant, map[string]any{"rule_type": "domain", "subdomain_name": "www.example.com.", "copied_from": 0})},
			withoutDates: dateless,
		},
		{
			name:     "myrasec_tag_waf_rules",
			resource: dataSourceMyrasecTagWAFRules,
			config:   filter(map[string]any{"tag_id": 7}),
			// The provider reads the tag before it lists the rules.
			lookup:       dataSourceReadLookup{requests: []string{"GET /tags/7"}},
			path:         "/tag/7/waf-rules",
			paged:        true,
			attribute:    "waf_rules",
			rows:         []map[string]any{with(wafRule, map[string]any{"tagId": 7})},
			want:         []map[string]any{with(wafRuleWant, map[string]any{"tag_id": 7})},
			withoutDates: dateless,
		},
	}
}

// dataSourceReadCaseOf returns the case with the passed name
func dataSourceReadCaseOf(t *testing.T, cases []dataSourceReadCase, name string) dataSourceReadCase {
	t.Helper()

	for _, tc := range cases {
		if tc.name == name {
			return tc
		}
	}
	t.Fatalf("there is no case %s", name)

	return dataSourceReadCase{}
}

// TestDataSourceReadRowsWithoutDates covers rows that come without some of their dates.
// The read must not fail on such a row. The state holds an empty text for a date the row
// lacks. It keeps the other dates and every other attribute of the row.
//
// The test runs for the cases of TestDataSourceRead that name such rows and for the data
// sources of dataSourceReadDateCases.
func TestDataSourceReadRowsWithoutDates(t *testing.T) {
	t.Parallel()

	for _, tc := range append(dataSourceReadCases(), dataSourceReadDateCases()...) {
		if len(tc.withoutDates) == 0 {
			continue
		}

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, dateless := range tc.withoutDates {
				t.Run(dateless.name, func(t *testing.T) {
					t.Parallel()

					var row, want any = tc.rows[0], tc.want[0]
					for _, path := range dateless.api {
						row = dataSourceReadChange(row, path, func(object map[string]any, name string) { delete(object, name) })
					}
					for _, path := range dateless.state {
						want = dataSourceReadChange(want, path, func(object map[string]any, name string) { object[name] = "" })
					}

					api := tc.api(t, []map[string]any{row.(map[string]any)})
					d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, api)
					dataSourceReadCheckRead(t, d, diags, tc.attribute, []map[string]any{want.(map[string]any)})
					tc.checkRequests(t, requests, tc.query, 1)
				})
			}
		})
	}
}

// TestDataSourceReadDomainPausedUntil covers what the provider does with a domain row
// that holds a date in "pausedUntil": it writes the date to the state in the form of the
// other dates. The API sends no such date in the list of the domains.
func TestDataSourceReadDomainPausedUntil(t *testing.T) {
	t.Parallel()

	tc := dataSourceReadCaseOf(t, dataSourceReadDateCases(), "myrasec_domains")
	row, want := maps.Clone(tc.rows[0]), maps.Clone(tc.want[0])
	row["pausedUntil"] = "2027-01-01T00:00:00+0100"
	want["paused_until"] = "2027-01-01T00:00:00+01:00"

	d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, tc.api(t, []map[string]any{row}))
	dataSourceReadCheckRead(t, d, diags, tc.attribute, []map[string]any{want})
	tc.checkRequests(t, requests, tc.query, 1)
}

// TestDataSourceReadSSLCertificateWithoutItsAttributes covers what the provider does with
// a listed certificate and an intermediate certificate that carry none of the attributes
// of the certificate itself: it lists the row with the attributes it has. The API sends
// these attributes with every certificate. The API client leaves them nil for a row
// without them.
func TestDataSourceReadSSLCertificateWithoutItsAttributes(t *testing.T) {
	t.Parallel()

	tc := dataSourceReadCaseOf(t, dataSourceReadCases(), "myrasec_ssl_certificates")
	rows := []map[string]any{{
		"subjectAlternatives": []string{"*.example.org"}, "wildcard": true, "extendedValidation": true,
		"subdomains": []string{"www.example.org"}, "sslConfigurationName": "modern",
		"intermediates": []any{map[string]any{"issuer": "CN=Example Root CA"}},
	}}
	want := []map[string]any{{
		"domain_name": "example.com", "id": 0, "subject": "", "algorithm": "", "valid_from": "", "valid_to": "", "fingerprint": "",
		"serial_number": "", "subject_alternatives": []any{"*.example.org"}, "wildcard": true, "extended_validation": true,
		"subdomains": []any{"www.example.org"}, "configuration_name": "modern",
		"intermediates": []any{map[string]any{
			"subject": "", "algorithm": "", "valid_from": "", "valid_to": "", "fingerprint": "", "serial_number": "",
			"issuer": "CN=Example Root CA",
		}},
		"created": "", "modified": "",
	}}

	d, diags, requests := dataSourceReadRun(t, tc.resource(), tc.config, tc.api(t, rows))
	dataSourceReadCheckRead(t, d, diags, tc.attribute, want)
	tc.checkRequests(t, requests, tc.query, 1)
}

// TestDataSourceReadMaintenanceTemplateAttributes covers the declaration of the listed
// maintenance templates: the provider computes every attribute of a listed template, a
// configuration cannot set one.
func TestDataSourceReadMaintenanceTemplateAttributes(t *testing.T) {
	t.Parallel()

	templates := dataSourceMyrasecMaintenanceTemplates().Schema["maintenance_templates"].Elem.(*schema.Resource)
	for name, attribute := range templates.Schema {
		if !attribute.Computed || attribute.Required || attribute.Optional {
			t.Errorf("maintenance_templates.%s: computed=%t required=%t optional=%t, want a computed attribute",
				name, attribute.Computed, attribute.Required, attribute.Optional)
		}
	}
}
