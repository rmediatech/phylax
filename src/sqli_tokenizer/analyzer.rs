use super::{SqliDetection, SqlTokenKind};

pub(super) fn classify_word(word: &str, next_is_paren: bool) -> SqlTokenKind {
    if next_is_paren {
        if word.eq_ignore_ascii_case("sleep") {
            return SqlTokenKind::Function("SLEEP");
        }
        if word.eq_ignore_ascii_case("pg_sleep") {
            return SqlTokenKind::Function("PG_SLEEP");
        }
        if word.eq_ignore_ascii_case("benchmark") {
            return SqlTokenKind::Function("BENCHMARK");
        }
        if word.eq_ignore_ascii_case("load_file") {
            return SqlTokenKind::Function("LOAD_FILE");
        }
        if word.eq_ignore_ascii_case("char") || word.eq_ignore_ascii_case("chr") {
            return SqlTokenKind::Function("CHAR");
        }
    }

    if word.eq_ignore_ascii_case("union") {
        SqlTokenKind::Keyword("UNION")
    } else if word.eq_ignore_ascii_case("select") {
        SqlTokenKind::Keyword("SELECT")
    } else if word.eq_ignore_ascii_case("all") || word.eq_ignore_ascii_case("distinct") {
        SqlTokenKind::Keyword("ALL")
    } else if word.eq_ignore_ascii_case("or") || word.eq_ignore_ascii_case("xor") {
        SqlTokenKind::Keyword("OR")
    } else if word.eq_ignore_ascii_case("and") {
        SqlTokenKind::Keyword("AND")
    } else if word.eq_ignore_ascii_case("from") {
        SqlTokenKind::Keyword("FROM")
    } else if word.eq_ignore_ascii_case("where") {
        SqlTokenKind::Keyword("WHERE")
    } else if word.eq_ignore_ascii_case("true")
        || word.eq_ignore_ascii_case("false")
        || word.eq_ignore_ascii_case("null")
    {
        SqlTokenKind::NumberLiteral
    } else if word.eq_ignore_ascii_case("like")
        || word.eq_ignore_ascii_case("rlike")
        || word.eq_ignore_ascii_case("is")
    {
        SqlTokenKind::Operator
    } else if word.eq_ignore_ascii_case("waitfor") {
        SqlTokenKind::Keyword("WAITFOR")
    } else if word.eq_ignore_ascii_case("delay") {
        SqlTokenKind::Keyword("DELAY")
    } else if word.eq_ignore_ascii_case("drop")
        || word.eq_ignore_ascii_case("truncate")
        || word.eq_ignore_ascii_case("alter")
    {
        SqlTokenKind::Keyword("DROP")
    } else if word.eq_ignore_ascii_case("table") || word.eq_ignore_ascii_case("database") {
        SqlTokenKind::Keyword("TABLE")
    } else if word.eq_ignore_ascii_case("exec")
        || word.eq_ignore_ascii_case("execute")
        || word.eq_ignore_ascii_case("xp_cmdshell")
    {
        SqlTokenKind::Keyword("EXEC")
    } else if word.eq_ignore_ascii_case("information_schema")
        || word.eq_ignore_ascii_case("pg_catalog")
        || word.eq_ignore_ascii_case("sqlite_master")
    {
        SqlTokenKind::Keyword("CATALOG")
    } else if word.eq_ignore_ascii_case("outfile") || word.eq_ignore_ascii_case("dumpfile") {
        SqlTokenKind::Keyword("OUTFILE")
    } else {
        SqlTokenKind::Identifier
    }
}

pub(super) fn evaluate_token_stream(stream: &[SqlTokenKind]) -> Option<SqliDetection> {
    let len = stream.len();
    for i in 0..len {
        match stream[i] {
            // 1. Dangerous Functions (SLEEP, PG_SLEEP, BENCHMARK, LOAD_FILE)
            SqlTokenKind::Function(fname @ ("SLEEP" | "PG_SLEEP" | "BENCHMARK")) => {
                return Some(SqliDetection::BlindTimeDelay(fname));
            }
            SqlTokenKind::Function("LOAD_FILE") => {
                return Some(SqliDetection::CatalogOrFileProbe("LOAD_FILE"));
            }
            SqlTokenKind::Keyword("CATALOG") => {
                return Some(SqliDetection::CatalogOrFileProbe("SYSTEM_CATALOG"));
            }
            SqlTokenKind::Keyword("OUTFILE") => {
                return Some(SqliDetection::CatalogOrFileProbe("INTO_OUTFILE"));
            }

            // 2. WAITFOR DELAY
            SqlTokenKind::Keyword("WAITFOR") => {
                if i + 1 < len && stream[i + 1] == SqlTokenKind::Keyword("DELAY") {
                    return Some(SqliDetection::BlindTimeDelay("WAITFOR DELAY"));
                }
            }

            // 3. UNION [ALL] [(] SELECT
            SqlTokenKind::Keyword("UNION") => {
                for tok in stream.iter().skip(i + 1).take(4) {
                    if *tok == SqlTokenKind::Keyword("SELECT") {
                        return Some(SqliDetection::UnionExtraction("UNION SELECT"));
                    }
                }
            }

            // 4. Stacked Queries: `; SELECT`, `; DROP`, `; EXEC`, `; WAITFOR`
            SqlTokenKind::Semicolon => {
                if i + 1 < len {
                    if let SqlTokenKind::Keyword("SELECT" | "DROP" | "EXEC" | "WAITFOR") =
                        stream[i + 1]
                    {
                        return Some(SqliDetection::StackedQuery("stacked_sql_statement"));
                    }
                }
            }

            // 5. Boolean Tautologies:
            // Pattern A: [String/Num/Paren] OR [String/Num] = [String/Num]
            // Pattern B: StringLiteral OR [String/Num] CommentTail (`' OR 1--`)
            SqlTokenKind::Keyword("OR" | "AND") => {
                let preceded_by_literal = i > 0
                    && matches!(
                        stream[i - 1],
                        SqlTokenKind::StringLiteral
                            | SqlTokenKind::NumberLiteral
                            | SqlTokenKind::Paren
                    );

                if preceded_by_literal {
                    // Skip optional parens after OR
                    let mut j = i + 1;
                    while j < len && stream[j] == SqlTokenKind::Paren {
                        j += 1;
                    }
                    if j < len
                        && matches!(
                            stream[j],
                            SqlTokenKind::StringLiteral
                                | SqlTokenKind::NumberLiteral
                                | SqlTokenKind::Identifier
                        )
                    {
                        // Advance past left operand (and any trailing closing parens/quotes)
                        let mut k = j + 1;
                        while k < len
                            && matches!(
                                stream[k],
                                SqlTokenKind::Paren | SqlTokenKind::StringLiteral
                            )
                        {
                            k += 1;
                        }
                        if k < len && stream[k] == SqlTokenKind::Operator {
                            let mut m = k + 1;
                            while m < len && stream[m] == SqlTokenKind::Paren {
                                m += 1;
                            }
                            if m < len
                                && matches!(
                                    stream[m],
                                    SqlTokenKind::StringLiteral
                                        | SqlTokenKind::NumberLiteral
                                        | SqlTokenKind::Identifier
                                )
                            {
                                return Some(SqliDetection::BooleanTautology(
                                    "literal_or_equality",
                                ));
                            }
                        }
                    }

                    // `' OR 1--` or `' OR true#`
                    if stream[i] == SqlTokenKind::Keyword("OR")
                        && j + 1 < len
                        && matches!(
                            stream[j],
                            SqlTokenKind::NumberLiteral | SqlTokenKind::StringLiteral
                        )
                        && stream[j + 1] == SqlTokenKind::CommentTail
                    {
                        return Some(SqliDetection::BooleanTautology("or_literal_comment"));
                    }
                }
            }

            _ => {}
        }
    }
    None
}

