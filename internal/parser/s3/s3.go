package s3

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/model"
)

const maxSampleObjects = 20

var (
	ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

	// Γραμμές εξόδου από `aws s3 ls`:
	// 1) Λίστα buckets: "2026-12-07 00:01:02 thetoppers.htb"
	awsLsBucketRegex = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\s*$`)
	// 2) Λίστα objects: "2026-12-07 00:01:02      11322 index.php"
	awsLsObjectRegex = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(\d+)\s+(.+)$`)
	// 3) Λίστα prefixes (φακέλων): "                           PRE images/"
	awsLsPrefixRegex = regexp.MustCompile(`^PRE\s+([^\s]+)\s*$`)

	// Γραμμές μεταφοράς από `aws s3 cp / mv / sync`:
	// "upload: exploits/shell.php to s3://thetoppers.htb/shell.php"
	awsUploadRegex   = regexp.MustCompile(`(?i)^upload:\s+(.+?)\s+to\s+s3://([^/\s]+)(?:/([^\r\n]*))?\s*$`)
	awsDownloadRegex = regexp.MustCompile(`(?i)^download:\s+s3://([^/\s]+)(?:/([^\s]+))?\s+to\s+(.+)\s*$`)

	// Εξαγωγή s3://<bucket>[/<prefix>] από command line
	s3URIRegex = regexp.MustCompile(`s3://([a-zA-Z0-9._-]+)(?:/([^\s"']*))?`)
	httpURLReg = regexp.MustCompile(`https?://[^\s"']+`)
)

// Δομές XML για native S3 HTTP αποκρίσεις (AWS S3, LocalStack, MinIO, Ceph).
type xmlListBucketResult struct {
	XMLName        xml.Name          `xml:"ListBucketResult"`
	Name           string            `xml:"Name"`
	Prefix         string            `xml:"Prefix"`
	Contents       []xmlS3Object     `xml:"Contents"`
	CommonPrefixes []xmlCommonPrefix `xml:"CommonPrefixes"`
}

type xmlListAllMyBucketsResult struct {
	XMLName xml.Name        `xml:"ListAllMyBucketsResult"`
	Buckets []xmlBucketItem `xml:"Buckets>Bucket"`
}

type xmlBucketItem struct {
	Name string `xml:"Name"`
}

type xmlS3Object struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

type xmlCommonPrefix struct {
	Prefix string `xml:"Prefix"`
}

// Δομές JSON για `aws s3api list-buckets` & `list-objects-v2`.
type s3apiOutput struct {
	Name           string                 `json:"Name"`
	Prefix         string                 `json:"Prefix"`
	KeyCount       *int                   `json:"KeyCount"`
	MaxKeys        *int                   `json:"MaxKeys"`
	IsTruncated    *bool                  `json:"IsTruncated"`
	Buckets        []s3apiBucket          `json:"Buckets"`
	Contents       []s3apiObject          `json:"Contents"`
	CommonPrefixes []s3apiCommonPrefix    `json:"CommonPrefixes"`
	Services       map[string]interface{} `json:"services"`
}

type s3apiBucket struct {
	Name string `json:"Name"`
}

type s3apiObject struct {
	Key  string `json:"Key"`
	Size int64  `json:"Size"`
}

type s3apiCommonPrefix struct {
	Prefix string `json:"Prefix"`
}

type bucketData struct {
	name          string
	objects       []string
	uploadedFiles []string
	canRead       bool
	canWrite      bool
}

// LooksLikeS3 ελέγχει ντετερμινιστικά αν το περιεχόμενο (και το προαιρετικό command context)
// αντιστοιχεί σε έξοδο S3-Compatible Object Storage (S3 XML ListBucketResult, MinIO, LocalStack,
// ή ρητά scoped s3/s3api εντολή με --endpoint-url ή --no-sign-request).
// Απορρίπτει unscoped προσωπικές/εταιρικές κλήσεις `aws s3` χωρίς --endpoint-url / --no-sign-request.
func LooksLikeS3(raw []byte, cmdLine string) (isComplete bool, matched bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, false
	}

	if isUnscopedCloudAWSCommand(cmdLine) {
		return false, false
	}

	// Αν υπάρχει HTTP response header (π.χ. από `curl -i`), κρατάμε και το body ξεχωριστά.
	headersPart, bodyPart := splitOptionalHTTPHeaders(trimmed)
	bodyTrim := bytes.TrimSpace(bodyPart)

	// 1. Έλεγχος S3 XML αποκρίσεων (<ListBucketResult> / <ListAllMyBucketsResult>)
	if bytes.Contains(bodyTrim, []byte("<ListBucketResult")) {
		if !bytes.Contains(bodyTrim, []byte("</ListBucketResult>")) {
			return false, true
		}
		return true, true
	}
	if bytes.Contains(bodyTrim, []byte("<ListAllMyBucketsResult")) {
		if !bytes.Contains(bodyTrim, []byte("</ListAllMyBucketsResult>")) {
			return false, true
		}
		return true, true
	}

	// 2. Έλεγχος JSON (aws s3api ή LocalStack health endpoint)
	if len(bodyTrim) > 0 && bodyTrim[0] == '{' {
		if !json.Valid(bodyTrim) {
			// Μόνο αν η εντολή ήταν aws s3api θεωρούμε ότι γράφεται ακόμα
			if isAWSCommand(cmdLine) {
				return false, true
			}
			return false, false
		}
		var probe s3apiOutput
		if err := json.Unmarshal(bodyTrim, &probe); err == nil {
			if len(probe.Buckets) > 0 {
				return true, true
			}
			if probe.Name != "" && (probe.Contents != nil || probe.KeyCount != nil || probe.MaxKeys != nil || probe.IsTruncated != nil) {
				return true, true
			}
			if isLocalStackS3JSON(probe.Services, headersPart) {
				return true, true
			}
		}
	}

	// 3. Έλεγχος HTTP headers για LocalStack / S3 ακόμη και χωρίς XML/JSON body
	if len(headersPart) > 0 && bytes.Contains(bytes.ToLower(headersPart), []byte("x-localstack")) {
		return true, true
	}

	// 4. Έλεγχος AWS CLI text output (`aws s3 ls`, `aws s3 cp`, `aws s3 sync`, `aws s3 mv`)
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	hasUploadOrDownload := false
	awsLsMatches := 0
	for i := 0; i < 40 && scanner.Scan(); i++ {
		line := cleanTerminalLine(scanner.Text())
		if line == "" {
			continue
		}
		if awsUploadRegex.MatchString(line) || awsDownloadRegex.MatchString(line) {
			hasUploadOrDownload = true
			break
		}
		if awsLsObjectRegex.MatchString(line) || awsLsPrefixRegex.MatchString(line) || awsLsBucketRegex.MatchString(line) {
			awsLsMatches++
		}
	}

	if hasUploadOrDownload {
		return true, true
	}
	if isAWSCommand(cmdLine) && awsLsMatches > 0 {
		return true, true
	}
	// Ακόμα και χωρίς cmdLine (π.χ. manual redirect `aws s3 ls s3://... > s3.txt`), αν έχει >= 2 γραμμές aws ls format (PRE + timestamp size key)
	if awsLsMatches >= 2 && bytes.Contains(trimmed, []byte("PRE ")) {
		return true, true
	}

	return false, false
}

// Parse μετατρέπει εξόδους S3-Compatible Object Storage (S3 XML / MinIO / LocalStack / scoped s3 CLI)
// σε GraphMutations (Ontology v2), μοντελοποιώντας κάθε bucket ως 1 κόμβο ENDPOINT (resource_type="s3_bucket")
// με bounded sample_objects ώστε να μην προκαλείται ποτέ Graph Bloat από χιλιάδες αρχεία.
func Parse(raw []byte, meta model.SourceMeta) ([]model.GraphMutation, error) {
	if isUnscopedCloudAWSCommand(meta.CommandLine) {
		return nil, errors.New("skipping unscoped AWS CLI command without --endpoint-url or --no-sign-request")
	}
	complete, matched := LooksLikeS3(raw, meta.CommandLine)
	if !matched {
		return nil, errors.New("not a recognized S3-compatible storage output")
	}
	if !complete {
		return nil, errors.New("incomplete S3 XML/JSON output")
	}

	cmdCtx := parseCommandContext(meta.CommandLine)
	headersRaw, bodyRaw := splitOptionalHTTPHeaders(bytes.TrimSpace(raw))
	bodyTrim := bytes.TrimSpace(bodyRaw)

	if bytes.Contains(bytes.ToLower(headersRaw), []byte("x-localstack")) {
		cmdCtx.isLocalStack = true
	}

	buckets := make(map[string]*bucketData)
	getBucket := func(name string) *bucketData {
		clean := strings.Trim(strings.TrimSpace(name), "/")
		if clean == "" {
			return nil
		}
		b, ok := buckets[clean]
		if !ok {
			b = &bucketData{name: clean}
			buckets[clean] = b
		}
		return b
	}

	// 1. Προσπάθεια XML parsing (<ListBucketResult> ή <ListAllMyBucketsResult>)
	parsedStructured := false
	if idx := bytes.Index(bodyTrim, []byte("<ListBucketResult")); idx >= 0 {
		var lbr xmlListBucketResult
		if err := xml.Unmarshal(bodyTrim[idx:], &lbr); err == nil {
			parsedStructured = true
			// Raw HTTP ListBucketResult χωρίς AWS auth flags υποδηλώνει δημόσιο/unauthenticated bucket listing
			if !cmdCtx.hasExplicitAuth {
				cmdCtx.isAnonymous = true
			}
			bName := lbr.Name
			if bName == "" {
				bName = cmdCtx.targetBucket
			}
			if bName == "" && cmdCtx.endpointHost != "" {
				bName = cmdCtx.endpointHost
			}
			if b := getBucket(bName); b != nil {
				b.canRead = true
				for _, cp := range lbr.CommonPrefixes {
					if strings.TrimSpace(cp.Prefix) != "" {
						b.objects = append(b.objects, strings.TrimSpace(cp.Prefix))
					}
				}
				for _, obj := range lbr.Contents {
					if strings.TrimSpace(obj.Key) != "" {
						b.objects = append(b.objects, strings.TrimSpace(obj.Key))
					}
				}
			}
		}
	} else if idx := bytes.Index(bodyTrim, []byte("<ListAllMyBucketsResult")); idx >= 0 {
		var lam xmlListAllMyBucketsResult
		if err := xml.Unmarshal(bodyTrim[idx:], &lam); err == nil {
			parsedStructured = true
			if !cmdCtx.hasExplicitAuth {
				cmdCtx.isAnonymous = true
			}
			for _, bk := range lam.Buckets {
				if b := getBucket(bk.Name); b != nil {
					b.canRead = true
				}
			}
		}
	}

	// 2. Προσπάθεια JSON parsing (s3api ή LocalStack health JSON)
	if !parsedStructured && len(bodyTrim) > 0 && bodyTrim[0] == '{' {
		var jOut s3apiOutput
		if err := json.Unmarshal(bodyTrim, &jOut); err == nil {
			if isLocalStackS3JSON(jOut.Services, headersRaw) {
				cmdCtx.isLocalStack = true
				parsedStructured = true
			}
			if len(jOut.Buckets) > 0 {
				parsedStructured = true
				for _, bk := range jOut.Buckets {
					if b := getBucket(bk.Name); b != nil {
						b.canRead = true
					}
				}
			}
			if jOut.Name != "" || (cmdCtx.targetBucket != "" && jOut.Contents != nil) {
				parsedStructured = true
				bName := jOut.Name
				if bName == "" {
					bName = cmdCtx.targetBucket
				}
				if b := getBucket(bName); b != nil {
					b.canRead = true
					for _, cp := range jOut.CommonPrefixes {
						if strings.TrimSpace(cp.Prefix) != "" {
							b.objects = append(b.objects, strings.TrimSpace(cp.Prefix))
						}
					}
					for _, obj := range jOut.Contents {
						if strings.TrimSpace(obj.Key) != "" {
							b.objects = append(b.objects, strings.TrimSpace(obj.Key))
						}
					}
				}
			}
		}
	}

	// 3. Parsing AWS CLI text output (`aws s3 ls`, `aws s3 cp/mv/sync`)
	if !parsedStructured {
		scanner := bufio.NewScanner(bytes.NewReader(bodyTrim))
		scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for scanner.Scan() {
			line := cleanTerminalLine(scanner.Text())
			if line == "" {
				continue
			}

			if um := awsUploadRegex.FindStringSubmatch(line); um != nil {
				bName, objKey := um[2], strings.TrimSpace(um[3])
				if objKey == "" {
					objKey = path.Base(strings.ReplaceAll(strings.TrimSpace(um[1]), `\`, "/"))
				}
				if b := getBucket(bName); b != nil {
					b.canWrite = true
					if objKey != "" {
						b.objects = append(b.objects, objKey)
						b.uploadedFiles = append(b.uploadedFiles, objKey)
					}
				}
				continue
			}

			if dm := awsDownloadRegex.FindStringSubmatch(line); dm != nil {
				bName, objKey := dm[1], strings.TrimSpace(dm[2])
				if b := getBucket(bName); b != nil {
					b.canRead = true
					if objKey != "" {
						b.objects = append(b.objects, objKey)
					}
				}
				continue
			}

			if pm := awsLsPrefixRegex.FindStringSubmatch(line); pm != nil {
				bName := cmdCtx.targetBucket
				if bName == "" {
					bName = "default-bucket"
				}
				if b := getBucket(bName); b != nil {
					b.canRead = true
					b.objects = append(b.objects, joinPrefix(cmdCtx.targetPrefix, pm[1]))
				}
				continue
			}

			if om := awsLsObjectRegex.FindStringSubmatch(line); om != nil {
				bName := cmdCtx.targetBucket
				if bName == "" {
					bName = "default-bucket"
				}
				if b := getBucket(bName); b != nil {
					b.canRead = true
					b.objects = append(b.objects, joinPrefix(cmdCtx.targetPrefix, strings.TrimSpace(om[2])))
				}
				continue
			}

			// Λίστα buckets (`aws s3 ls` χωρίς s3:// target bucket)
			if cmdCtx.targetBucket == "" {
				if bm := awsLsBucketRegex.FindStringSubmatch(line); bm != nil {
					if b := getBucket(bm[1]); b != nil {
						b.canRead = true
					}
				}
			}
		}
	}

	if len(buckets) == 0 && !cmdCtx.isLocalStack {
		return nil, nil
	}

	var mut model.GraphMutation
	addedNodes := make(map[string]bool)
	addedEdges := make(map[string]bool)

	// Ταξινόμηση ονομάτων buckets για 100% ντετερμινιστικό output
	bucketNames := make([]string, 0, len(buckets))
	for k := range buckets {
		bucketNames = append(bucketNames, k)
	}
	sort.Strings(bucketNames)

	// Καθορισμός του S3-Compatible Endpoint (HOST ή VHOST + SERVICE) χωρίς τυφλό fallback σε s3.amazonaws.com
	firstBucketHint := ""
	if len(bucketNames) > 0 {
		firstBucketHint = bucketNames[0]
	}
	svcKey, hostLabel := emitS3ServiceEndpoint(&mut, addedNodes, addedEdges, cmdCtx, firstBucketHint)

	if cmdCtx.isLocalStack {
		fKey := canon.FindingKey(svcKey, "localstack-s3-exposed")
		if !addedNodes[fKey] {
			addedNodes[fKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeFinding,
				CanonicalKey: fKey,
				Label:        fmt.Sprintf("Exposed LocalStack S3 Service (%s)", hostLabel),
				Properties: map[string]any{
					"category":    string(model.CategoryMisconfig),
					"detector_id": "localstack-s3-exposed",
					"severity":    "medium",
					"matched_at":  cmdCtx.rawEndpointURL,
				},
			})
			addEdgeOnce(&mut, addedEdges, model.EdgeInput{
				SourceKey:  svcKey,
				TargetKey:  fKey,
				Relation:   model.RelHasFinding,
				Status:     model.StatusDiscovered,
				Confidence: 95,
			})
		}
	}

	for _, bName := range bucketNames {
		b := buckets[bName]
		uniqueObjs := uniqueSortedObjectsByInterest(b.objects)
		sampleObjs := uniqueObjs
		if len(sampleObjs) > maxSampleObjects {
			sampleObjs = sampleObjs[:maxSampleObjects]
		}

		perms := derivePermissionsLabel(b.canRead, b.canWrite)
		epKey := fmt.Sprintf("ep:%s:%s:S3:/%s", svcKey, hostLabel, strings.ToLower(b.name))

		epProps := map[string]any{
			"resource_type": "s3_bucket",
			"bucket":        b.name,
			"object_count":  len(uniqueObjs),
		}
		if perms != "" {
			epProps["permissions"] = perms
		}
		if len(sampleObjs) > 0 {
			epProps["sample_objects"] = sampleObjs
		}
		if cmdCtx.isAnonymous {
			epProps["anonymous_access"] = true
		}
		if cmdCtx.rawEndpointURL != "" {
			epProps["endpoint_url"] = cmdCtx.rawEndpointURL
		}

		if !addedNodes[epKey] {
			addedNodes[epKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeEndpoint,
				CanonicalKey: epKey,
				Label:        fmt.Sprintf("s3://%s", b.name),
				Properties:   epProps,
			})
		}
		addEdgeOnce(&mut, addedEdges, model.EdgeInput{
			SourceKey:  svcKey,
			TargetKey:  epKey,
			Relation:   model.RelHasEndpoint,
			Status:     model.StatusDiscovered,
			Confidence: 95,
		})

		// Αυτόματη παραγωγή Finding όταν επιβεβαιώνεται unauthenticated/anonymous πρόσβαση
		if cmdCtx.isAnonymous && b.canRead {
			fKey := canon.FindingKey(epKey, "s3-anonymous-list")
			if !addedNodes[fKey] {
				addedNodes[fKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeFinding,
					CanonicalKey: fKey,
					Label:        fmt.Sprintf("Unauthenticated S3 Bucket Listing: s3://%s", b.name),
					Properties: map[string]any{
						"category":     string(model.CategoryMisconfig),
						"detector_id":  "s3-anonymous-list",
						"severity":     "medium",
						"matched_at":   fmt.Sprintf("s3://%s", b.name),
						"object_count": len(uniqueObjs),
					},
				})
				addEdgeOnce(&mut, addedEdges, model.EdgeInput{
					SourceKey:  epKey,
					TargetKey:  fKey,
					Relation:   model.RelHasFinding,
					Status:     model.StatusDiscovered,
					Confidence: 95,
				})
			}
		}

		if b.canWrite && cmdCtx.isAnonymous {
			sev := "high"
			for _, up := range b.uploadedFiles {
				if isExecutableWebExtension(up) {
					sev = "critical"
					break
				}
			}
			fKey := canon.FindingKey(epKey, "s3-anonymous-write")
			matchedTarget := fmt.Sprintf("s3://%s", b.name)
			if len(b.uploadedFiles) > 0 {
				matchedTarget = fmt.Sprintf("s3://%s/%s", b.name, b.uploadedFiles[0])
			}
			fProps := map[string]any{
				"category":    string(model.CategoryVuln),
				"detector_id": "s3-anonymous-write",
				"severity":    sev,
				"matched_at":  matchedTarget,
				"cwe":         "CWE-284",
			}
			if len(b.uploadedFiles) > 0 {
				fProps["uploaded_objects"] = b.uploadedFiles
			}
			if !addedNodes[fKey] {
				addedNodes[fKey] = true
				mut.Nodes = append(mut.Nodes, model.NodeInput{
					Type:         model.NodeFinding,
					CanonicalKey: fKey,
					Label:        fmt.Sprintf("Unauthenticated S3 Bucket Write: s3://%s", b.name),
					Properties:   fProps,
				})
				addEdgeOnce(&mut, addedEdges, model.EdgeInput{
					SourceKey:  epKey,
					TargetKey:  fKey,
					Relation:   model.RelHasFinding,
					Status:     model.StatusDiscovered,
					Confidence: 95,
				})
			}
		}
	}

	if len(mut.Nodes) == 0 && len(mut.Edges) == 0 {
		return nil, nil
	}
	return []model.GraphMutation{mut}, nil
}

type commandContext struct {
	rawEndpointURL  string
	endpointHost    string
	endpointScheme  string
	endpointPort    int
	targetBucket    string
	targetPrefix    string
	isAnonymous     bool
	hasExplicitAuth bool
	isLocalStack    bool
}

func parseCommandContext(cmdLine string) commandContext {
	ctx := commandContext{
		endpointScheme: "https",
		endpointPort:   443,
	}
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return ctx
	}

	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "--no-sign-request") {
		ctx.isAnonymous = true
	}
	if strings.Contains(lower, "--profile") || strings.Contains(lower, "authorization:") || strings.Contains(lower, "aws_access_key_id=") {
		ctx.hasExplicitAuth = true
	}

	tokens := splitCommandTokens(trimmed)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == "--endpoint-url" && i+1 < len(tokens):
			applyEndpointURL(&ctx, tokens[i+1])
			i++
		case strings.HasPrefix(tok, "--endpoint-url="):
			applyEndpointURL(&ctx, strings.TrimPrefix(tok, "--endpoint-url="))
		case (tok == "--bucket" || tok == "-b") && i+1 < len(tokens) && isAWSCommand(trimmed):
			ctx.targetBucket = strings.Trim(tokens[i+1], `"'/`)
			i++
		case strings.HasPrefix(tok, "--bucket="):
			ctx.targetBucket = strings.Trim(strings.TrimPrefix(tok, "--bucket="), `"'/`)
		}
	}

	// Εξαγωγή s3://<bucket>/<prefix> αν υπάρχει (π.χ. `aws s3 ls s3://thetoppers.htb`)
	if ctx.targetBucket == "" {
		if sm := s3URIRegex.FindStringSubmatch(trimmed); sm != nil {
			ctx.targetBucket = sm[1]
			ctx.targetPrefix = strings.TrimPrefix(sm[2], "/")
		}
	}

	// Αν η εντολή ήταν π.χ. `curl -s http://s3.thetoppers.htb/` χωρίς `--endpoint-url`
	if ctx.endpointHost == "" && !isAWSCommand(trimmed) {
		if um := httpURLReg.FindString(trimmed); um != "" {
			applyEndpointURL(&ctx, um)
			if u, err := url.Parse(um); err == nil {
				p := strings.Trim(u.Path, "/")
				if p != "" && !strings.Contains(p, "/") && ctx.targetBucket == "" {
					ctx.targetBucket = p
				}
			}
		}
	}

	return ctx
}

func applyEndpointURL(ctx *commandContext, rawURL string) {
	cleaned := strings.Trim(strings.TrimSpace(rawURL), `"'`)
	u, err := url.Parse(cleaned)
	if err != nil || u.Host == "" {
		return
	}
	ctx.rawEndpointURL = cleaned
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	ctx.endpointScheme = scheme
	host, port := splitHostAndPort(u.Host, scheme)
	ctx.endpointHost = host
	ctx.endpointPort = port
}

func emitS3ServiceEndpoint(
	mut *model.GraphMutation,
	addedNodes map[string]bool,
	addedEdges map[string]bool,
	ctx commandContext,
	fallbackBucket string,
) (svcKey string, hostLabel string) {
	host := ctx.endpointHost
	scheme := ctx.endpointScheme
	port := ctx.endpointPort
	if host == "" {
		// Αν δεν δόθηκε ρητό --endpoint-url (π.χ. offline S3 XML αρχείο ή s3://domain.htb --no-sign-request),
		// αποφεύγουμε τη δημιουργία πλασματικού κόμβου s3.amazonaws.com!
		cand := strings.TrimSpace(ctx.targetBucket)
		if cand == "" {
			cand = strings.TrimSpace(fallbackBucket)
		}
		if cand != "" && strings.Contains(cand, ".") {
			host = cand
		} else if cand != "" {
			host = cand + ".s3.local"
		} else {
			host = "s3-storage.local"
		}
		scheme = "http"
		port = 80
	}

	svcName := scheme
	if port == 4566 || port == 9000 || ctx.isLocalStack {
		svcName = "s3"
	}

	if canon.IsIPAddress(host) {
		ip := canon.NormalizeHost(host)
		hostKey := canon.HostKey(ip)
		hostLabel = ip
		if !addedNodes[hostKey] {
			addedNodes[hostKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeHost,
				CanonicalKey: hostKey,
				Label:        ip,
				Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
			})
		}
		svcKey = canon.ServiceKey(hostKey, "tcp", port)
		svcProps := map[string]any{
			"port":    port,
			"proto":   "tcp",
			"service": svcName,
			"product": "S3-Compatible Object Storage",
		}
		if ctx.isLocalStack {
			svcProps["product"] = "LocalStack S3"
		}
		if !addedNodes[svcKey] {
			addedNodes[svcKey] = true
			mut.Nodes = append(mut.Nodes, model.NodeInput{
				Type:         model.NodeService,
				CanonicalKey: svcKey,
				Label:        fmt.Sprintf("%s:%d/tcp (%s)", ip, port, svcName),
				Properties:   svcProps,
			})
		}
		addEdgeOnce(mut, addedEdges, model.EdgeInput{
			SourceKey:  hostKey,
			TargetKey:  svcKey,
			Relation:   model.RelExposes,
			Status:     model.StatusDiscovered,
			Confidence: 90,
		})
		return svcKey, hostLabel
	}

	fqdn := canon.NormalizeFQDN(host)
	hostLabel = fqdn
	vhKey := canon.VHostKey(fqdn)
	if !addedNodes[vhKey] {
		addedNodes[vhKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: vhKey,
			Label:        fqdn,
			Properties:   map[string]any{"fqdn": fqdn},
		})
	}

	svcKey = canon.ServiceKey(vhKey, "tcp", port)
	svcProps := map[string]any{
		"port":    port,
		"proto":   "tcp",
		"service": svcName,
		"product": "S3-Compatible Object Storage",
	}
	if ctx.isLocalStack {
		svcProps["product"] = "LocalStack S3"
	}
	if !addedNodes[svcKey] {
		addedNodes[svcKey] = true
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeService,
			CanonicalKey: svcKey,
			Label:        fmt.Sprintf("%s:%d/tcp (%s)", fqdn, port, svcName),
			Properties:   svcProps,
		})
	}
	addEdgeOnce(mut, addedEdges, model.EdgeInput{
		SourceKey:  svcKey,
		TargetKey:  vhKey,
		Relation:   model.RelServesVHost,
		Status:     model.StatusDiscovered,
		Confidence: 90,
	})
	return svcKey, hostLabel
}

// isUnscopedCloudAWSCommand ανιχνεύει κλήσεις `aws s3` / `aws s3api` που ΔΕΝ έχουν `--endpoint-url`
// (π.χ. MinIO / LocalStack / on-prem VHost) και ΔΕΝ είναι `--no-sign-request` (anonymous bucket test),
// ώστε να μην εισάγονται ποτέ κατά λάθος προσωπικοί ή εταιρικοί λογαριασμοί AWS στο engagement.db.
func isUnscopedCloudAWSCommand(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" || !isAWSCommand(trimmed) {
		return false
	}
	// Το `awslocal` στοχεύει πάντα LocalStack, άρα επιτρέπεται.
	for _, tok := range splitCommandTokens(trimmed) {
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
		base = strings.TrimSuffix(base, ".exe")
		if base == "awslocal" {
			return false
		}
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "--endpoint-url") || strings.Contains(lower, "--no-sign-request") {
		return false
	}
	return true
}

func isAWSCommand(cmdLine string) bool {
	tokens := splitCommandTokens(cmdLine)
	for _, tok := range tokens {
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
		base = strings.TrimSuffix(base, ".exe")
		if base == "aws" || base == "awslocal" {
			return true
		}
	}
	return false
}

func isLocalStackS3JSON(services map[string]interface{}, headers []byte) bool {
	if len(services) > 0 {
		if raw, ok := services["s3"]; ok {
			st := strings.ToLower(fmt.Sprint(raw))
			if st == "running" || st == "available" || st == "ready" {
				return true
			}
		}
	}
	return len(headers) > 0 && bytes.Contains(bytes.ToLower(headers), []byte("x-localstack"))
}

// splitOptionalHTTPHeaders διαχωρίζει τυχόν HTTP status/headers (π.χ. από `curl -i`) από το XML/JSON σώμα.
func splitOptionalHTTPHeaders(raw []byte) (headers []byte, body []byte) {
	if !bytes.HasPrefix(raw, []byte("HTTP/1.")) && !bytes.HasPrefix(raw, []byte("HTTP/2")) {
		return nil, raw
	}
	cur := raw
	var collectedHeaders []byte
	for bytes.HasPrefix(cur, []byte("HTTP/")) {
		sep := []byte("\r\n\r\n")
		idx := bytes.Index(cur, sep)
		if idx < 0 {
			sep = []byte("\n\n")
			idx = bytes.Index(cur, sep)
		}
		if idx < 0 {
			return cur, nil
		}
		collectedHeaders = append(collectedHeaders, cur[:idx]...)
		collectedHeaders = append(collectedHeaders, '\n')
		cur = bytes.TrimSpace(cur[idx+len(sep):])
	}
	return collectedHeaders, cur
}

func splitHostAndPort(hostPort, scheme string) (string, int) {
	defPort := 80
	if scheme == "https" {
		defPort = 443
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
		return h, defPort
	}
	return strings.Trim(hostPort, "[]"), defPort
}

func cleanTerminalLine(s string) string {
	noANSI := ansiRegex.ReplaceAllString(s, "")
	if idx := strings.LastIndexByte(noANSI, '\r'); idx >= 0 && idx+1 < len(noANSI) {
		noANSI = noANSI[idx+1:]
	}
	return strings.TrimSpace(strings.TrimRight(noANSI, "\r"))
}

func splitCommandTokens(cmd string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range cmd {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func joinPrefix(prefix, item string) string {
	p := strings.Trim(prefix, "/")
	if p == "" {
		return item
	}
	if strings.HasPrefix(item, p+"/") {
		return item
	}
	return p + "/" + item
}

func derivePermissionsLabel(canRead, canWrite bool) string {
	switch {
	case canRead && canWrite:
		return "READ, WRITE"
	case canWrite:
		return "WRITE"
	case canRead:
		return "READ"
	default:
		return ""
	}
}

// uniqueSortedObjectsByInterest αφαιρεί διπλότυπα και βάζει σε προτεραιότητα high-interest αρχεία
// (.php, .env, .htaccess, .bak, .sql, keys, flags) ώστε το bounded sample_objects να μη χάνει ποτέ κρίσιμα ευρήματα.
func uniqueSortedObjectsByInterest(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, it := range items {
		clean := strings.TrimSpace(it)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	sort.Slice(out, func(i, j int) bool {
		pi := objectInterestScore(out[i])
		pj := objectInterestScore(out[j])
		if pi != pj {
			return pi > pj
		}
		return out[i] < out[j]
	})
	return out
}

func objectInterestScore(key string) int {
	lower := strings.ToLower(key)
	base := path.Base(lower)
	if isExecutableWebExtension(lower) {
		return 100
	}
	if strings.HasPrefix(base, ".env") || base == ".htaccess" || base == ".htpasswd" ||
		strings.Contains(base, "flag") || base == "user.txt" || base == "root.txt" ||
		strings.Contains(base, "id_rsa") || strings.Contains(base, "secret") || strings.Contains(base, "cred") {
		return 95
	}
	for _, ext := range []string{".pem", ".key", ".pfx", ".kdbx", ".sql", ".db", ".sqlite", ".bak", ".old", ".zip", ".tar", ".gz", ".config", ".conf", ".yml", ".yaml", ".json", ".xml"} {
		if strings.HasSuffix(lower, ext) {
			return 80
		}
	}
	if strings.HasSuffix(lower, "/") {
		return 40
	}
	for _, staticExt := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf"} {
		if strings.HasSuffix(lower, staticExt) {
			return 10
		}
	}
	return 50
}

func isExecutableWebExtension(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, ext := range []string{".php", ".phtml", ".phar", ".php5", ".aspx", ".ashx", ".asp", ".jsp", ".jspx", ".war", ".cgi", ".pl"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func addEdgeOnce(mut *model.GraphMutation, seen map[string]bool, ed model.EdgeInput) {
	sig := fmt.Sprintf("%s->%s:%s", ed.SourceKey, ed.TargetKey, ed.Relation)
	if seen[sig] {
		return
	}
	seen[sig] = true
	mut.Edges = append(mut.Edges, ed)
}
