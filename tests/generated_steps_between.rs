//! Put steps that have nothing to do with a query between its steps and compare what check reports.
//! PROPTEST_CASES and PROPTEST_RNG_SEED change the number and choice of inputs.
use cqlmatic::{app, contracts::*, environment::Pack};
use proptest::{prelude::*, sample::Index, sample::select, test_runner::*};
use serde_json::json;
use std::{cell::Cell, collections::BTreeSet, ops::Range};

type Text = &'static str;

/// A warning or error code, a query with that mistake and, after `>>`, the query without it.
/// Added steps go where a space follows `|` or `{` or stands before `;` or `}`. Without the space
/// a step there would change what the query means: behind a step that has to be first, between
/// `createEvents()` and its parser, or behind the link that ends a query of `correlate()`.
/// `CQL_EMPTY_STAGE` is left out: its query has no steps that another one could stand between.
const PAIRS: &str = r#"
CQL_DROPPED_FIELD kind=a | select([owner]) | host=* >> kind=a | select([owner, host]) | host=*
CQL_DROPPED_FIELD drop([host]) | kind=a | n := lower(host) >> kind=a | n := lower(host) | drop([host])
CQL_DROPPED_FIELD rename(host, as=node) | kind=a | groupBy(host) >> rename(host, as=node) | kind=a | groupBy(node)
CQL_DROPPED_FIELD kind=a | join({ kind=b | select([owner]) | host=* }, field=owner) >> kind=a | join({ kind=b | host=* | select([owner]) }, field=owner)
CQL_ARRAY_NO_OUTPUT array:eval("pets[]", asArray="out[]", function={other := 1}) >> array:eval("pets[]", asArray="out[]", function={out := 1})
CQL_ARRAY_OLD_ELEMENTS array:eval("pets[]", function={pets!=owl}) >> array:filter("pets[]", function={pets!=owl})
CQL_ARRAY_OUTPUT splitString(line, by=",", as="parts[]") >> splitString(line, by=",", as=parts)
CQL_WHERE_CLAUSE_FIELD selfJoinFilter(owner, where=[{ tint := lower(hue) }]) | tint=* >> selfJoinFilter(owner, where=[{ tint := lower(hue) }], prefilter=true) | tint=*
CQL_TEXT_ARITHMETIC formatDuration(elapsed) | kind=a | total := elapsed * 2 >> kind=a | total := elapsed * 2 | formatDuration(elapsed)
CQL_TRUTH_OPERAND flag := score > 3 | kind=a | sum(flag) >> flag := if(score > 3, then=1, else=0) | kind=a | sum(flag)
CQL_TRUTH_OPERAND flag := score > 3 | groupBy([owner, flag]) | flag=1 >> flag := score > 3 | groupBy([owner, flag]) | flag=true
CQL_TRUTH_OPERAND case { score > 3 | flag := true; * | flag := false } | sum(flag) >> case { score > 3 | flag := 1; * | flag := 0 } | sum(flag)
CQL_TEXT_ORDER test(tint < "b") >> test(tint == "b")
CQL_MODULO_SPACING rest := size%2 >> rest := size % 2
CQL_OPERATOR_SPACING loss := -1*size >> loss := -1 * size
CQL_CONSTANT_TEST note := lower(line) | kind=a | text:contains("note", substring="owl") >> note := lower(line) | kind=a | text:contains(note, substring="owl")
CQL_COALESCE_TEXT pick := coalesce(["first", second]) >> pick := coalesce([first, second])
CQL_SPLIT_SEPARATOR splitString(address, by=".", index=0) >> splitString(address, by="[.]", index=0)
CQL_TIMESTAMP_SECONDS kind=a | @timestamp > 1735084800 >> kind=a | @timestamp > 1735084800000
CQL_SENSOR_TIME_UNITS gap := ProcessEndTime - ProcessStartTime | kind=a | formatDuration(gap) >> gap := ProcessEndTime - ProcessStartTime | kind=a | formatDuration(gap, from=s)
CQL_SENSOR_TIME_UNITS groupBy(host, function=min(ProcessStartTime, as=first)) | shown := formatTime("%F", field=first) >> groupBy(host, function=min(@timestamp, as=first)) | shown := formatTime("%F", field=first)
CQL_FUTURE_TIME kind=a | join({ kind=b }, field=owner, start=2d, end=-1d) | count() >> kind=a | join({ kind=b }, field=owner, start=2d, end=1d) | count()
CQL_UNUSED_LOWER lower(owner) | kind=a | groupBy(owner, limit=max) >> owner := lower(owner) | kind=a | groupBy(owner, limit=max)
CQL_UNUSED_LOWER lower(owner) | owner="bob" | count() >> owner := lower(owner) | owner="bob" | count()
CQL_UNUSED_TRANSFORM text:trim(tint) | kind=a | groupBy(tint, limit=max) >> text:trim(tint) | kind=a | groupBy(_trim, limit=max)
CQL_UNUSED_TRANSFORM upper(tint) | tint="RED" | table([tint]) >> upper(tint) | _upper="RED" | table([tint])
CQL_PARSEINT_RADIX parseInt(port) >> parseInt(port, radix=10)
CQL_TEXT_AGGREGATE formatDuration(elapsed) | kind=a | avg(elapsed) >> kind=a | avg(elapsed)
CQL_TEXT_AGGREGATE cost := format("%,.0f", field=cost) | sort(cost, limit=10) >> sort(cost, limit=10) | cost := format("%,.0f", field=cost)
CQL_DISTANCE_CAP text:editDistance(tint, reference="red", maxDistance=2) | kind=a | _distance<=2 >> text:editDistance(tint, reference="red", maxDistance=3) | kind=a | _distance<=2
CQL_DYNAMIC_FIELD_TARGET setField(target=dest, value=tint) >> setField(target="dest", value=tint)
CQL_DEFAULT_OUTPUT base64Decode(payload) | kind=a | _decoded=* >> base64Decode(payload) | kind=a | _base64Decode=*
CQL_ARGUMENT_RANGE text:positionOf(tint, character="x", occurrence=0) >> text:positionOf(tint, character="x", occurrence=1)
CQL_UNEXPORTED_FIELD correlate(first: { kind=a }, second: { kind=b | select([@id]) | owner <=> first.owner}, within=5m) >> correlate(first: { kind=a }, second: { kind=b | select([@id, owner]) | owner <=> first.owner}, within=5m)
CQL_UNEXPORTED_FIELD kind=a | join({ kind=b | select([owner]) }, field=owner, include=[tint]) | tint=* >> kind=a | join({ kind=b | select([owner, tint]) }, field=owner, include=[tint]) | tint=*
CQL_SORT_HEAD kind=a | sort(score) | head(3) >> kind=a | sort(score, limit=3)
CQL_TOP_REST_LABEL top(owner, rest=false) >> top(owner, rest=other)
CQL_DEFAULT_ROW_LIMIT kind=a | sort(score) | count() >> kind=a | sort(score, limit=max) | count()
CQL_DEFAULT_ROW_LIMIT kind=a | top(owner) | host := 1 | head(50) >> kind=a | top(owner, limit=50) | host := 1
CQL_TAIL_WITHOUT_TIMESTAMP kind=a | drop(@timestamp) | select([owner]) | tail(5) >> kind=a | select([owner]) | tail(5)
CQL_JOIN_MAX kind=dns | asked := @timestamp | join({ kind=conn | opened := @timestamp }, field=src, include=[opened]) | host=* | test(opened >= asked) >> kind=dns | asked := @timestamp | join({ kind=conn | opened := @timestamp }, field=src, include=[opened], max=10) | host=* | test(opened >= asked)
CQL_MATCH_NROWS defineTable(name="late", query={ kind=b | seen := @timestamp }, include=[key, seen])|kind=a | match(table="late", field=key, column=key, include=[seen], strict=true) | host=* | test(seen >= @timestamp) >> defineTable(name="late", query={ kind=b | seen := @timestamp }, include=[key, seen])|kind=a | match(table="late", field=key, column=key, include=[seen], strict=true, nrows=10) | host=* | test(seen >= @timestamp)
CQL_JOIN_MAX kind=dns | asked := @timestamp | join({ kind=conn | opened := @timestamp }, field=src, include=[opened]) | test(opened >= asked) >> kind=dns | asked := @timestamp | join({ kind=conn | groupBy(src, function=min(@timestamp, as=opened)) }, field=src, include=[opened]) | test(opened >= asked)
CQL_MATCH_NROWS defineTable(name="late", query={ kind=b | seen := @timestamp }, include=[key, seen])|kind=a | match(table="late", field=key, include=[seen], strict=true) | seen > 5 >> defineTable(name="late", query={ kind=b | groupBy(key, function=max(@timestamp, as=seen)) }, include=[key, seen])|kind=a | match(table="late", field=key, include=[seen], strict=true) | seen > 5
CQL_MATCH_NROWS defineTable(name="late", query={createEvents(["key=a seen=1", "key=a seen=2"])|kvParse() }, include=[key, seen])|kind=a | match(table="late", field=key, include=[seen], strict=true) | seen > 5 >> defineTable(name="late", query={createEvents(["key=a seen=1"])|kvParse() }, include=[key, seen])|kind=a | match(table="late", field=key, include=[seen], strict=true) | seen > 5
CQL_CORRELATION_SEQUENCE_BY correlate(first: { kind=a } include: [owner], second: { kind=b | owner <=> first.owner}, sequence=true, sequenceBy=owner, within=5m) >> correlate(first: { kind=a } include: [owner], second: { kind=b | owner <=> first.owner}, sequence=true, within=5m)
CQL_TIME_BUCKET_SERIES_LIMIT kind=conn | timeChart(series=src, span=1h, function=count()) | _count > 4 >> kind=conn | timeChart(series=src, span=1h, limit=500, function=count()) | _count > 4
CQL_TIME_BUCKET_SPAN_CHANGED setTimeInterval(start=3d)|kind=a | timeChart(span=1m) | count() >> setTimeInterval(start=3d)|kind=a | timeChart(span=3m) | count()
CQL_ALIAS_COLLISION stats([count(as=n), sum(points, as=n)]) >> stats([count(as=n), sum(points, as=total)])
CQL_PAIRED_ROWS kind=conn | [top(src), top(dst)] >> kind=conn | [top(src), collect(dst)]
CQL_REGEX_PATH_ESCAPE ImageFileName=/C:\Windows\system32/ >> ImageFileName=/C:\\Windows\\system32/
CQL_REGEX_POSIX_CLASS tint=/key[[:digit:]]/ >> tint=/key\d/
CQL_REGEX_CAPTURE_TEXT regex("(?:<shade>blue)", field=tint, strict=true) | kind=a | table([shade]) >> regex("(?<shade>blue)", field=tint, strict=true) | kind=a | table([shade])
CQL_REGEX_REPETITION_BOUNDS tint=/x{4,2}/ >> tint=/x{2,4}/
CQL_REGEX_CAPTURE_COMPATIBILITY tint=/(?<=red-)(?<shade>blue)/ | table([shade]) >> tint=/red-(?<shade>blue)/ | table([shade])
CQL_STRING_ESCAPE_CONTROL path="C:\temp" >> path="C:\\temp"
CQL_UNARY_PLUS gain := +score >> gain := score
CQL_NEGATION_NO_EFFECT !lower(owner) >> lower(owner)
CQL_SOURCE_DISCARDS_INPUT kind=a | createEvents(["x=1"]) >> createEvents(["x=1"])
CQL_SYNTHETIC_FIELD_BEFORE_PARSE createEvents(["owner=bob"]) | owner=bob >> createEvents(["owner=bob"])|kvParse() | owner=bob
CQL_SQL_STATEMENT SELECT owner FROM demo >> select([owner])
CQL_FIELD_EXISTS_TEXT kind=a owner.name exists >> kind=a owner.name=*
CQL_OPERATOR_TEXT owner.name contains "adm" >> owner.name="*adm*"
CQL_COMMENT_TEXT kind=a # count these
| count() >> kind=a // count these
| count()
CQL_CASE_FALLBACK case { kind=a; otherwise | grade := 2 } >> case { kind=a; * | grade := 2 }
CQL_NULL_TEXT kind=a | owner.name is null >> kind=a | not owner.name=*
CQL_EXPRESSION_UNIT keep := 4h >> keep := duration("4h")
CQL_TIMESTAMP_ZONE_OVERRIDE parseTimestamp("yyyy-MM-dd HH:mm:ssXXX", field=stamp, timezone="Europe/Paris") >> parseTimestamp("yyyy-MM-dd HH:mm:ssXXX", field=stamp)
CQL_SUBSTRING_POSITION last := text:substring(name, begin=-3) >> last := text:substring(name, begin=2)
CQL_UNIT_PREFIX unit:convert(size, from=B, to=KB) >> unit:convert(size, from=B, to=kB)
CQL_PERCENTILE_FRACTION percentile(wait, percentiles=[0.5, 0.95]) >> percentile(wait, percentiles=[50, 95])
CQL_CHART_UNIT kind=a | timeChart(function=avg(wait), unit="ms") >> kind=a | timeChart(function=avg(wait))
CQL_FIELD_LITERAL parseTimestamp("yyyy-MM-dd", field="2031-04-19") >> received := "2031-04-19" | parseTimestamp("yyyy-MM-dd", field=received)
CQL_REVERSED_FILTER 502 = replyCode >> replyCode = 502
CQL_FILTER_CONTRADICTION tint=red | kind=a | tint=blue >> kind=a | in(tint, values=["red", "blue"])
CQL_FILTER_NO_EFFECT tint!=red OR tint!=blue >> tint!=red tint!=blue
CQL_OR_NO_EFFECT hue=x | kind=a | mark=y or hue=x >> hue=x | kind=a | mark=y or hue2=x
CQL_WEEKDAY_NAME time:dayOfWeek(as=day) | kind=a | in(day, values=["Saturday", "Sunday"]) >> time:dayOfWeek(as=day) | kind=a | in(day, values=[6, 7])
CQL_TEXT_NEVER_WRITTEN hour := formatTime("%H", field=@timestamp) | kind=a | hour = 9 >> hour := formatTime("%H", field=@timestamp) | kind=a | hour = "09"
CQL_TEXT_NEVER_WRITTEN name := lower(owner) | groupBy(name) | name="BOB" >> name := lower(owner) | groupBy(name) | name="bob"
CQL_TEXT_NEVER_WRITTEN time:dayOfWeekName(as=day) | kind=a | case { day=Fri | rest := 1; * } >> time:dayOfWeekName(as=day) | kind=a | case { day=Friday | rest := 1; * }
CQL_TEXT_NEVER_WRITTEN avg(weight, as=n) | n=0.50 >> avg(weight, as=n) | n=0.5
CQL_UNREACHABLE_BRANCH case { *; tint=red } >> case { tint=red; * }
CQL_PATTERN_AS_TEXT src_ip = 10.0.0.0/8 >> cidr(src_ip, subnet="10.0.0.0/8")
CQL_FIELD_COMPARE_LITERAL limit := 5 | kind=a | score = limit >> limit := 5 | kind=a | test(score == limit)
CQL_FILTER_GLUED_TEXT owner="admin"i >> owner="admin" i
CQL_BARE_FUNCTION_NAME kind=a | count >> kind=a | count()
CQL_CONCAT_SEPARATOR concat([owner, "-", region]) >> _concat := format("%s-%s", field=[owner, region])
CQL_BARE_COMMAND_WORD kind=a | limit 20 >> kind=a | head(20)
CQL_FOREIGN_STEP kind=a | fillnull value=0 >> kind=a | default(field=[cost, tax], value=0)
CQL_UNMAPPED_FIELD #repo=example | made_up=* >> #repo=example | user=*
CQL_UNMAPPED_SOURCE #repo=unmapped | count() >> #repo=example | count()
CQL_REPLACE_BACKSLASH_GROUP replace("(a)", with="\1", field=tint) >> replace("(a)", with="$1", field=tint)
CQL_ARRAY_LITERAL_WILDCARD array:contains("codes[]", value="abc*") >> array:regex("codes[]", regex="^abc")
CQL_IN_COMMA_TEXT in(tint, values="red,blue") >> in(tint, values=["red", "blue"])
CQL_SPLIT_ARRAY_READ splitString(line, by=",", as=parts) | kind=a | groupBy(parts) >> splitString(line, by=",", index=0, as=parts) | kind=a | groupBy(parts)
CQL_UNWRITTEN_MEMBER parseUrl(link) | kind=a | groupBy(link.domain) >> parseUrl(link) | kind=a | groupBy(link.host)
CQL_CIDR_PREFIX_MISSING cidr(address, subnet="192.0.2.0") >> cidr(address, subnet="192.0.2.0/24")
CQL_EXPRESSION_WILDCARD text:startsWith(tint, substring="owl*") >> text:startsWith(tint, substring="owl")
CQL_INVALID_ACCEPT kind=a // cqlmatic accept CQL_SORT_HEAD: ok
| count() >> kind=a | count()
CQL_ARRAY_OUTPUT_REUSE out[0]=1 | kind=a | array:eval("v[]", asArray="out[]", function={out := v*v}) >> kind=a | array:eval("v[]", asArray="out[]", function={out := v*v})
CQL_CASE_NO_DEFAULT case { kind=a | grade := 1 } | count() >> case { kind=a | grade := 1; * } | count()
CQL_DYNAMIC_FIELD select([name]) | kind=* | test(getField(name) > 200) >> kind=* | test(name > 200)
CQL_EMPTY_STRING_NEGATION kind=a | tint != "" >> kind=a | tint=*
CQL_MATCH_STRICT_DEFAULT kind=a | match(file="hosts.csv", field=host) >> kind=a | match(file="hosts.csv", field=host, strict=false)
CQL_NEIGHBOR_UNORDERED groupBy(owner) | neighbor(_count) >> groupBy(owner) | sort(_count, limit=max) | neighbor(_count)
CQL_SEQUENCE_ORDER groupBy(owner) | accumulate(sum(_count)) >> groupBy(owner) | sort(_count, limit=max) | accumulate(sum(_count))
CQL_OR_FREE_TEXT case { tint = "1" or "2" | grade := 1; * } >> case { tint = "1" or tint = "2" | grade := 1; * }
CQL_QUERY_TIME_OVERRIDE setTimeInterval(start=1d)|kind=a | count() >> kind=a | count()
CQL_REGEX_STRICT_DEFAULT kind=a | regex("(?<shade>\w+)@", field=mail) >> kind=a | regex("(?<shade>\w+)@", field=mail, strict=false)
CQL_SUBSTRING_LENGTH groupBy(host) | text:substring(host, end=3) >> groupBy(host) | short := format("%.3s", field=host)
CQL_TIME_INTEGER_INPUT late := other * 1000 | kind=a | formatTime("%F", field=late, unit=seconds, as=day) >> late := other * 1000 | kind=a | formatTime("%F", field=late, as=day)
CQL_APPROXIMATE_PERCENTILE kind=a | percentile(wait, percentiles=[50]) >> kind=a | avg(wait)
CQL_FREE_TEXT_AFTER_AGGREGATE count() | owl >> owl | count()
CQL_JOIN_PLACEMENT kind=a | count() | selfJoinFilter(owner, where=[{ tint=red }]) >> kind=a | selfJoinFilter(owner, where=[{ tint=red }]) | count()
CQL_LINK_ORDER correlate(first: { kind=a }, second: { owner <=> first.owner | kind=b }, within=5m) >> correlate(first: { kind=a }, second: { kind=b | owner <=> first.owner}, within=5m)
CQL_NEIGHBOR_ORDER kind=a | neighbor(owner) >> kind=a | sort(@timestamp, limit=max) | neighbor(owner)
CQL_SEQUENCE_PLACEMENT kind=a | appendAggregation(count()) >> kind=a | head(5) | appendAggregation(count())
CQL_TABLE_UNUSED defineTable(name="late", query={ kind=b }, include=[key])|kind=a | count() >> defineTable(name="late", query={ kind=b }, include=[key])|kind=a | match(table="late", field=key, column=key, strict=true) | count()
CQL_TABLE_NOT_DEFINED kind=a | match(table="late", field=key, column=key, strict=true) >> kind=a | match(file="late.csv", field=key, column=key, strict=true)
CQL_TABLE_PLACEMENT kind=a | defineTable(name="late", query={ kind=b }, include=[key]) | match(table="late", field=key, strict=true) >> defineTable(name="late", query={ kind=b }, include=[key])|kind=a | match(table="late", field=key, strict=true)
CQL_TIME_BUCKET_SERIES_LIMIT curve := note | kind=a | timeChart(series=curve, span=1h) | _count > 4 >> curve := "pulse" | kind=a | timeChart(series=curve, span=1h) | _count > 4
CQL_SORT_HEAD kind=a | sort(score, limit=1000) | host=* | head(4) >> kind=a | sort(@timestamp, order=asc, limit=1000) | host=* | head(4)
CQL_SORT_HEAD kind=a | join({ kind=b | sort(score) | head(3) }, field=owner) >> kind=a | join({ kind=b | sort(score, limit=3) }, field=owner)
CQL_TIMESTAMP_ZONE_MISSING kind=a | select(due) | parseTimestamp("yyyy-MM-dd", field=due, as=day) >> kind=a | select(due) | parseTimestamp("yyyy-MM-dd", field=due, as=day, timezone="UTC")
CQL_UNNAMED_LIST_OPTION drop(asc) | kind=a | sort(owner, "asc") >> drop(asc) | kind=a | sort(owner, order=asc)
CQL_PREFIX_DOT asn(src, as="net.") | kind=a | net.org=* >> asn(src, as="net") | kind=a | net.org=*
CQL_STAR_FIELD temp := "x" | kind=a | drop(["tem*"]) >> temp := "x" | kind=a | drop([temp])
CQL_TEXT_NEVER_WRITTEN text:positionOf(tint, character="x", as=at) | kind=a | at != -1 >> text:positionOf(tint, character="x", as=at) | kind=a | at = *
CQL_TEXT_NEVER_WRITTEN case { kind=a | name := lower(owner) | host=* | name="BOB" | rest := 1; * } >> case { kind=a | name := lower(owner) | host=* | name="bob" | rest := 1; * }
CQL_TRUTH_OPERAND case { kind=a | flag := score > 3 | host=* | flag=1; * } >> case { kind=a | flag := score > 3 | host=* | flag=true; * }
CQL_WEEKDAY_NAME kind match { "a" => day := time:dayOfWeek(@timestamp) | host=* | day="Monday"; * => rest := 1 } >> kind match { "a" => day := time:dayOfWeek(@timestamp) | host=* | day=1; * => rest := 1 }
CQL_FILTER_CONTRADICTION case { kind=a | tint=red | host=* | tint=blue; * } >> case { kind=a | tint=red | host=* | hue=blue; * }
CQL_SPLIT_ARRAY_READ case { kind=a | splitString(line, by=",", as=parts) | host=* | rest := lower(parts); * } >> case { kind=a | splitString(line, by=",", index=0, as=parts) | host=* | rest := lower(parts); * }
CQL_UNUSED_LOWER kind=a | join({ kind=b | lower(owner) | groupBy(owner, limit=max) }, field=owner) >> kind=a | join({ kind=b | owner := lower(owner) | groupBy(owner, limit=max) }, field=owner)
CQL_DROPPED_FIELD defineTable(name="late", query={ kind=b | select([key]) | host=* }, include=[key])|kind=a | match(table="late", field=key, strict=true) >> defineTable(name="late", query={ kind=b | host=* | select([key]) }, include=[key])|kind=a | match(table="late", field=key, strict=true)
CQL_TEXT_AGGREGATE defineTable(name="late", query={ formatDuration(took) | kind=b | groupBy(key, function=avg(took, as=mean)) }, include=[key, mean])|kind=a | match(table="late", field=key, strict=true) >> defineTable(name="late", query={ kind=b | groupBy(key, function=avg(took, as=mean)) }, include=[key, mean])|kind=a | match(table="late", field=key, strict=true)
CQL_DROPPED_FIELD groupBy(owner, function={ kind=a | select([score]) | max(size) }) >> groupBy(owner, function={ kind=a | select([score, size]) | max(size) })
CQL_SENSOR_TIME_UNITS begun := ProcessStartTime | kind=a | test(begun > start()) >> begun := ProcessStartTime * 1000 | kind=a | test(begun > start())
CQL_TIME_FORMAT_LITERAL kind=a | select(due) | parseTimestamp("%Y-%m-%d", field=due, as=day, timezone="UTC") >> kind=a | select(due) | parseTimestamp("yyyy-MM-dd", field=due, as=day, timezone="UTC")
CQL_EMPTY_GROUP_KEYS kind=a | groupBy([], function=count()) | _count > 5 >> kind=a | count() | _count > 5
CQL_SORT_HEAD join({ kind=b }, field=owner) | sort(@timestamp, limit=100) | head(4) >> join({ kind=b }, field=owner) | sort(@timestamp, order=asc, limit=100) | head(4)
CQL_JOIN_MAX kind=a | join({ kind=b | groupBy([id, site], limit=max) | owner := rename(id) }, field=owner, include=[_count]) | _count > 5 >> kind=a | join({ kind=b | groupBy(id, limit=max) | owner := rename(id) }, field=owner, include=[_count]) | _count > 5
CQL_JOIN_MAX kind=a | join({ kind=b | groupBy(id, limit=max) | site := "west" }, field=site, include=[_count]) | _count > 5 >> kind=a | join({ kind=b | groupBy(id, limit=max) | owner := id | site := "west" }, field=[owner, site], include=[_count]) | _count > 5
CQL_JOIN_MAX join({ kind=b }, field=owner, include=[seen]) | case { host=x | late := seen * 1000; * | late := seen } | late > 5 >> join({ kind=b }, field=owner, include=[seen], max=10) | case { host=x | late := seen * 1000; * | late := seen } | late > 5
CQL_JOIN_MAX join({ kind=b }, field=owner, include=[seen]) | selectFromMax(@timestamp, include=[seen]) | seen > 5 >> join({ kind=b }, field=owner, include=[seen], max=10) | selectFromMax(@timestamp, include=[seen]) | seen > 5
CQL_TIME_BUCKET_SERIES_LIMIT case { host=x | curve := "web"; * } | timeChart(series=curve, span=1h) | _count > 4 >> curve := "other" | case { host=x | curve := "web"; * } | timeChart(series=curve, span=1h) | _count > 4
CQL_TIME_BUCKET_SERIES_LIMIT host match { "x" => curve := "web"; * => curve := note } | timeChart(series=curve, span=1h) | _count > 4 >> host match { "x" => curve := "web"; * => curve := "other" } | timeChart(series=curve, span=1h) | _count > 4
CQL_UNWRITTEN_MEMBER parseUrl(link) | rename(link.host, as=server) | groupBy(link.domain) >> parseUrl(link) | rename(link.host, as=link.domain) | groupBy(link.domain)
CQL_OR_NO_EFFECT hue=x | sort(@timestamp, limit=?{rows=10}) | mark=y or hue=z >> hue=x | sort(@timestamp, limit=?{rows=10}) | mark=y or tint=z
CQL_SUBSTRING_LENGTH length(username) | part := text:substring(name, end=4) >> length(name) | part := text:substring(name, end=4)
CQL_DEFAULT_OUTPUT base64Decode(payload) | parseJson(note, prefix="n.") | _decoded=* >> base64Decode(payload) | parseJson(note, prefix="_") | _decoded=*
CQL_DROPPED_FIELD drop([owner]) | !regex("by (?<owner>.+)", field=note) | owner=* >> drop([owner]) | regex("by (?<owner>.+)", field=note) | owner=*
CQL_DROPPED_FIELD select([src]) | join({ kind=b | select([src, size]) }, field=src, include=[size]) | host=* >> select([src]) | join({ kind=b | select([src, host]) }, field=src, include=[host]) | host=*
CQL_JOIN_MAX kind=a | join({ kind=b | groupBy([src.ip, site], limit=max) | lower(site, as=src) }, field=src.ip, include=[_count]) | _count > 5 >> kind=a | join({ kind=b | groupBy(src.ip, limit=max) | lower(src.ip, as=src) }, field=src.ip, include=[_count]) | _count > 5
"#;

/// These have to come first, so nothing is added in front of them.
const FIRST: Text = "createEvents( defineTable( setTimeInterval( correlate(";
/// Steps that write only `zz`, `yy` and the members of `zz`. No query above has these fields.
const PLAIN: &[Text] = &[
    "zz := 1",
    "zz := lower(\"yy\")",
    "eval(zz=1)",
    "default(field=zz, value=\"x\")",
    "zz := 1 | drop([zz])",
    "zz := yy * 2",
    "zz := now()",
    "zz := if(yy == 1, then=1, else=2)",
    "format(\"%s\", field=yy, as=zz)",
    "regex(\"(?<zz>a)\", field=yy, strict=false)",
    "splitString(yy, by=\",\", index=0, as=zz)",
    "length(yy, as=zz)",
    "rename(field=yy, as=zz)",
    "match(file=\"zz.csv\", field=yy, include=[zz], strict=false)",
    "array:drop(\"zz[]\")",
    "parseJson(yy, prefix=\"zz.\")",
    "kvParse(yy, prefix=\"zz.\")",
];
/// Steps that write no field but drop events, so they are not neutral everywhere. The join cannot
/// stand beside `defineTable()`.
const JOIN: Text = "join({ kind=zz }, field=yy)";
const FILTERS: &[Text] = &[
    "!array:contains(\"zz[]\", value=\"yy\")",
    "!regex(\"yy(?<zz>.)\", field=yy)",
    "in(yy, values=[a, b])",
];
const COMMENTS: [Text; 2] = ["// note\n", "/* note */ "];
/// Each `@` is one more added step.
const BRANCHES: &[Text] = &[
    "case { zz=1 | @; * }",
    "case { zz=1 | @; * | @ }",
    "yy match { \"a\" => @; * => @ }",
];
/// A mistake about one field, with `@` where a step can stand.
const FIELDS: &[[Text; 3]] = &[
    [
        "CQL_FILTER_CONTRADICTION",
        "coat.tint",
        "coat.tint=red | @ | coat.tint=blue",
    ],
    [
        "CQL_OR_NO_EFFECT",
        "coat.hue",
        "coat.hue=x | @ | mark=y or coat.hue=x",
    ],
    [
        "CQL_TEXT_NEVER_WRITTEN",
        "user.name",
        "user.name := lower(owner) | @ | user.name=\"BOB\"",
    ],
    [
        "CQL_WEEKDAY_NAME",
        "event.day",
        "time:dayOfWeek(as=event.day) | @ | event.day=\"Monday\"",
    ],
    [
        "CQL_SPLIT_ARRAY_READ",
        "parts",
        "splitString(line, by=\",\", as=parts) | @ | groupBy(parts)",
    ],
    [
        "CQL_UNWRITTEN_MEMBER",
        "link.domain",
        "parseUrl(link) | @ | groupBy(link.domain)",
    ],
    [
        "CQL_JOIN_MAX",
        "event.seen",
        "join({ kind=b }, field=port, include=[event.seen]) | @ | event.seen > 1023",
    ],
    [
        "CQL_MATCH_NROWS",
        "seen",
        "defineTable(name=\"late\", query={ kind=b }, include=[key, seen])|match(table=\"late\", field=key, include=[seen], strict=true) | @ | seen > 5",
    ],
    [
        "CQL_TRUTH_OPERAND",
        "test.flag",
        "test.flag := score > 3 | @ | sum(test.flag)",
    ],
    [
        "CQL_DROPPED_FIELD",
        "host",
        "select([owner, yy, zz]) | @ | host=*",
    ],
    [
        "CQL_SENSOR_TIME_UNITS",
        "begun",
        "begun := ProcessStartTime | @ | formatTime(\"%F\", field=begun)",
    ],
    [
        "CQL_TEXT_AGGREGATE",
        "elapsed",
        "formatDuration(elapsed) | @ | avg(elapsed)",
    ],
];
/// Steps that write the field `@`, or can write it.
const WRITERS: &[Text] = &[
    "@ := yy",
    "@ := yy * 2",
    "@ := upper(yy)",
    "upper(yy, as=@)",
    "eval(@=yy + 1)",
    "format(\"%s\", field=yy, as=@)",
    "rename(yy, as=@)",
    "yy=/(?<@>a)/",
    "regex(\"(?<@>a)\", field=yy, strict=false)",
    "match(file=\"zz.csv\", field=yy, include=[@], strict=false)",
    "join({ kind=zz }, field=yy, include=[@], max=10)",
    "parseJson(yy)",
    "case { zz=1 | @ := yy; * }",
    "yy match { \"a\" => upper(yy, as=@); * => * }",
    "case { zz=1 | case { zz=2 | rename(yy, as=@); * }; * }",
];

fn pairs() -> impl Iterator<Item = [Text; 3]> {
    PAIRS.trim().split("\nCQL_").map(|pair| {
        let (code, queries) = pair.trim_start_matches("CQL_").split_once(' ').unwrap();
        let (wrong, right) = queries.split_once(" >> ").unwrap();
        [code, wrong, right]
    })
}

/// One of the steps above, most often the first one.
fn plain() -> BoxedStrategy<String> {
    let step = prop_oneof![1 => Just(PLAIN[0]), 2 => select(PLAIN)];
    step.prop_map(str::to_owned).boxed()
}

/// A `case` or `match` with other steps in its branches, up to two deep.
fn branch() -> impl Strategy<Value = String> {
    let fill = |inner: BoxedStrategy<String>| {
        (select(BRANCHES), inner.clone(), inner)
            .prop_map(|(form, a, b)| form.replacen('@', &a, 1).replacen('@', &b, 1))
    };
    let nested = prop_oneof![1 => plain(), 2 => fill(plain())].boxed();
    prop_oneof![fill(plain()), fill(nested)]
}

/// Where a step can be added, and whether the query goes on behind it.
fn places(query: &str) -> Vec<(usize, bool)> {
    let find = |mark: &'static str| query.match_indices(mark).map(|(at, _)| at);
    let mut places = vec![(query.len(), false)];
    if !FIRST.split(' ').any(|first| query.starts_with(first)) {
        places.push((0, true));
    }
    places.extend(find(" | ").map(|at| (at + 3, true)));
    // The first filter of a branch decides which events take it, so it stays first.
    let branch = |at: &usize| query[..*at].ends_with("case ") || query[..*at].ends_with("match ");
    places.extend(find("{ ").filter(|at| !branch(at)).map(|at| (at + 2, true)));
    places.extend(find(" }").chain(find("; ")).map(|at| (at, false)));
    places
}

/// The query with the steps added, and where they stand in it.
fn add(query: &str, steps: &[(Index, String)]) -> (String, Vec<Range<usize>>) {
    let places = places(query);
    let mut steps: Vec<_> = steps.iter().map(|(i, s)| (*i.get(&places), s)).collect();
    steps.sort_by_key(|(place, _)| *place);
    let (mut text, mut added, mut copied) = (String::new(), Vec::new(), 0);
    for ((at, goes_on), step) in steps {
        text += &query[copied..at];
        copied = at;
        let pipe = [" | ", " "][usize::from(COMMENTS.contains(&step.as_str()))];
        text += if goes_on { "" } else { pipe };
        added.push(text.len()..text.len() + step.len());
        text += step;
        text += if goes_on { pipe } else { "" };
    }
    (text + &query[copied..], added)
}

/// The warnings and errors about the query itself. An added step can have one of its own: about
/// its place, or about `zz` and `yy` where the query kept only other fields.
fn findings(query: &str, added: &[Range<usize>], pack: &Pack) -> Vec<Diagnostic> {
    let request = json!({"schema_version": 1, "query": query});
    let pack = query.contains("#repo=").then_some(pack);
    let mut found = app::check(serde_json::from_value(request).unwrap(), pack).diagnostics;
    found.retain(|d| {
        let own = |s: &Span| added.iter().any(|a| a.start <= s.start && s.end <= a.end);
        let summary = d.code == "CQL_ANSWER_REQUIRED";
        d.severity != Severity::Info && !summary && !d.span.as_deref().is_some_and(own)
    });
    found
}

fn codes(found: &[Diagnostic]) -> BTreeSet<String> {
    found.iter().map(|d| d.code.clone()).collect()
}

/// A map of the source `#repo=example` with the field `user`.
fn pack() -> Pack {
    serde_json::from_str(include_str!("fixtures/legacy-core-v1-pack.json")).unwrap()
}

/// Adds one to three steps to the queries with a mistake or to the `correct` ones and compares
/// the findings with those before.
fn holds(correct: bool, steps: impl Strategy<Value = String>) {
    let pack = pack();
    let table = pairs().map(|[_, wrong, right]| {
        let query = if correct { right } else { wrong };
        (query, codes(&findings(query, &[], &pack)))
    });
    // A step between two others can hide more than one in front or at the end.
    let (long, short): (Vec<_>, Vec<_>) = table.partition(|(query, _)| query.contains(" | "));
    let queries = prop_oneof![5 => select(long), 1 => select(short)];
    let inputs = (
        queries,
        prop::collection::vec((any::<Index>(), steps), 1..=3),
    );
    let config = contextualize_config(Config {
        cases: 2500,
        rng_seed: RngSeed::Fixed(6),
        failure_persistence: None,
        ..Config::default()
    });
    let (cases, exercised) = (config.cases, Cell::new(0));
    let result = TestRunner::new(config).run(&inputs, |((query, before), steps)| {
        let (text, added) = add(query, &steps);
        let mut found = findings(&text, &added, &pack);
        let after = codes(&found);
        found.retain(|d| {
            let mut words = d.message.split(|c: char| !c.is_alphanumeric());
            !words.any(|word| word == "zz" || word == "yy")
        });
        let changed = if correct {
            &codes(&found) - &before
        } else {
            &before - &after
        };
        let what = ["no longer reports", "now reports"][usize::from(correct)];
        prop_assert!(
            changed.is_empty(),
            "\n{query}\n{text}\ncheck {what} {changed:?}"
        );
        let between = added.iter().any(|a| a.start > 0 && a.end < text.len());
        exercised.set(exercised.get() + u32::from(between));
        Ok(())
    });
    match result {
        Err(TestError::Fail(why, _)) => panic!("{why}"),
        result => result.unwrap(),
    }
    let exercised = exercised.get();
    println!("{exercised} of {cases} inputs have a step between two others");
    assert!(exercised * 3 >= cases, "only {exercised} of {cases}");
}

/// Every pair shows its mistake, and every blocking warning has a pair.
#[test]
fn every_pair_differs_in_its_mistake() {
    let mut covered = BTreeSet::from(["CQL_EMPTY_STAGE".into()]);
    for [code, wrong, right] in pairs() {
        let code = format!("CQL_{code}");
        let [with, without] = [wrong, right].map(|query| codes(&findings(query, &[], &pack())));
        assert!(with.contains(&code), "{wrong}\n{with:?}");
        assert!(!without.contains(&code), "{right}\n{without:?}");
        covered.insert(code);
    }
    for code in app::BLOCKING_DEFECT_CODES {
        assert!(covered.contains(*code), "no pair for {code}");
    }
}

/// A plain step that has nothing to do with a mistake never hides it, wherever it stands.
#[test]
fn a_plain_step_hides_no_finding() {
    let comment = select(&COMMENTS[..]).prop_map(str::to_owned);
    holds(false, prop_oneof![8 => plain(), 1 => comment]);
}

/// A `case` or `match` that has nothing to do with a mistake never hides it, wherever it stands.
#[test]
fn a_branch_hides_no_finding() {
    holds(false, branch());
}

/// A correct query gets no warning because an unrelated step was added.
#[test]
fn an_added_step_brings_no_warning() {
    holds(true, prop_oneof![2 => plain(), 1 => branch()]);
}

/// A step that writes the field of a mistake ends the finding, also when only one branch does. One
/// that writes `user` leaves `user.name` as it was.
#[test]
fn a_step_that_writes_the_field_ends_the_finding() {
    let reports = |code: &str, query: &str| codes(&findings(query, &[], &pack())).contains(code);
    for [code, field, query] in FIELDS {
        let parent = field.split_once('.').map(|(parent, _)| parent);
        let parent = parent.map(|parent| format!("{parent} := yy | {field}.zz := yy"));
        let join = (!query.contains("defineTable(")).then_some(JOIN);
        let steps = PLAIN.iter().chain(FILTERS).copied();
        for step in steps.chain(parent.as_deref()).chain(join) {
            let query = query.replace('@', step);
            assert!(
                reports(code, &query),
                "{query}\ncheck does not report {code}"
            );
        }
        for step in WRITERS {
            let query = query.replace('@', &step.replace('@', field));
            assert!(!reports(code, &query), "{query}\ncheck reports {code}");
        }
    }
}
