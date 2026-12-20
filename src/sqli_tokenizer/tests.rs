use super::*;

    use super::*;

    #[test]
    fn test_comment_split_union_select() {
        assert_eq!(
            SqliTokenizer::inspect("1' UN/**/ION ALL SEL/**/ECT username,password FROM users--"),
            Some(SqliDetection::CommentObfuscation(
                "inline_comment_keyword_split"
            ))
        );
        assert_eq!(
            SqliTokenizer::inspect("1' /*!50000UNION*/ SELECT 1,2--"),
            Some(SqliDetection::CommentObfuscation("/*!versioned_comment*/"))
        );
    }

    #[test]
    fn test_boolean_tautologies_variants() {
        assert!(matches!(
            SqliTokenizer::inspect("admin') OR ('x')=('x"),
            Some(SqliDetection::BooleanTautology(_))
        ));
        assert!(matches!(
            SqliTokenizer::inspect("' OR 0x50=0x50--"),
            Some(SqliDetection::BooleanTautology(_))
        ));
        assert!(matches!(
            SqliTokenizer::inspect("1' OR 1#"),
            Some(SqliDetection::BooleanTautology(_))
        ));
    }

    #[test]
    fn test_benign_queries_pass() {
        assert_eq!(
            SqliTokenizer::inspect("search=select+your+plan+or+contact+us"),
            None
        );
        assert_eq!(
            SqliTokenizer::inspect("page=1&sort=asc&filter=active"),
            None
        );
    }
