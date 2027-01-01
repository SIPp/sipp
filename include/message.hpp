/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 *  Author : Richard GAYRAUD - 04 Nov 2003
 *           Olivier Jacques
 *           From Hewlett Packard Company.
 *           Shriram Natarajan
 *           Peter Higginson
 *           Eric Miller
 *           Venkatesh
 *           Enrico Hartung
 *           Nasir Khan
 *           Lee Ballard
 *           Guillaume Teissier from FTR&D
 *           Wolfgang Beck
 *           Venkatesh
 *           Vlad Troyanker
 *           Charles P Wright from IBM Research
 *           Amit On from Followap
 *           Jan Andres from Freenet
 *           Ben Evans from Open Cloud
 *           Marc Van Diest from Belgacom
 *           Andy Aicken
 */

#ifndef __MESSAGE__
#define __MESSAGE__

#include <optional>
#include <string>
#include <vector>

class scenario;

struct MessageComponent;

typedef enum {
    E_Message_Literal,
    E_Message_Remote_IP,
    E_Message_Remote_Host,
    E_Message_Remote_Port,
    E_Message_Transport,
    E_Message_Local_IP,
    E_Message_Local_IP_Type,
    E_Message_Local_Port,
    E_Message_Server_IP,
    E_Message_Media_IP,
    E_Message_Media_Port,
    E_Message_Auto_Media_Port,
    E_Message_Media_IP_Type,
    E_Message_Call_Number,
    E_Message_DynamicId, // general usage, global, autoincrementing and wrapping counter
    E_Message_Call_ID,
    E_Message_CSEQ,
    E_Message_PID,
    E_Message_Service,
    E_Message_Branch,
    E_Message_Index,
    E_Message_Next_Url,
    E_Message_Len,
    E_Message_Peer_Tag_Param,
    E_Message_Routes,
    E_Message_Variable,
    E_Message_Fill,
    E_Message_Injection,
    E_Message_Last_Header,
    E_Message_Last_Header_Value,
    E_Message_Last_Request_URI,
    E_Message_Last_CSeq_Number,
    E_Message_Last_Message,
    E_Message_TDM_Map,
    E_Message_Authentication,
    E_Message_ClockTick,
    E_Message_Users,
    E_Message_UserID,
    E_Message_Timestamp,
    E_Message_Date,
    E_Message_SippVersion,
    E_Message_File,
    E_Message_Custom,
    E_Message_RTPStream_Audio_Port,
    E_Message_RTPStream_Video_Port,
    E_Message_RTPStream_Audio_SSRC,
    E_Message_RTPStream_Video_SSRC,
    E_Message_CryptoTag1Audio,
    E_Message_CryptoTag2Audio,
    E_Message_CryptoSuiteAesCm128Sha1801Audio,
    E_Message_CryptoSuiteAesCm128Sha1802Audio,
    E_Message_CryptoSuiteAesCm128Sha1321Audio,
    E_Message_CryptoSuiteAesCm128Sha1322Audio,
    E_Message_CryptoKeyParams1Audio,
    E_Message_CryptoKeyParams2Audio,
    E_Message_CryptoTag1Video,
    E_Message_CryptoTag2Video,
    E_Message_CryptoSuiteAesCm128Sha1801Video,
    E_Message_CryptoSuiteAesCm128Sha1802Video,
    E_Message_CryptoSuiteAesCm128Sha1321Video,
    E_Message_CryptoSuiteAesCm128Sha1322Video,
    E_Message_CryptoKeyParams1Video,
    E_Message_CryptoKeyParams2Video,
    E_Message_CryptoSuiteNullSha1801Audio,
    E_Message_CryptoSuiteNullSha1802Audio,
    E_Message_CryptoSuiteNullSha1321Audio,
    E_Message_CryptoSuiteNullSha1322Audio,
    E_Message_CryptoSuiteNullSha1801Video,
    E_Message_CryptoSuiteNullSha1802Video,
    E_Message_CryptoSuiteNullSha1321Video,
    E_Message_CryptoSuiteNullSha1322Video,
    E_Message_UEAesCm128Sha1801Audio,
    E_Message_UEAesCm128Sha1802Audio,
    E_Message_UEAesCm128Sha1321Audio,
    E_Message_UEAesCm128Sha1322Audio,
    E_Message_UEAesCm128Sha1801Video,
    E_Message_UEAesCm128Sha1802Video,
    E_Message_UEAesCm128Sha1321Video,
    E_Message_UEAesCm128Sha1322Video,
    E_Message_CryptoSuiteAesCm192Sha1801Audio,
    E_Message_CryptoSuiteAesCm192Sha1802Audio,
    E_Message_CryptoSuiteAesCm192Sha1321Audio,
    E_Message_CryptoSuiteAesCm192Sha1322Audio,
    E_Message_CryptoSuiteAesCm256Sha1801Audio,
    E_Message_CryptoSuiteAesCm256Sha1802Audio,
    E_Message_CryptoSuiteAesCm256Sha1321Audio,
    E_Message_CryptoSuiteAesCm256Sha1322Audio,
    E_Message_CryptoSuiteAesCm192Sha1801Video,
    E_Message_CryptoSuiteAesCm192Sha1802Video,
    E_Message_CryptoSuiteAesCm192Sha1321Video,
    E_Message_CryptoSuiteAesCm192Sha1322Video,
    E_Message_CryptoSuiteAesCm256Sha1801Video,
    E_Message_CryptoSuiteAesCm256Sha1802Video,
    E_Message_CryptoSuiteAesCm256Sha1321Video,
    E_Message_CryptoSuiteAesCm256Sha1322Video,
    E_Message_CryptoSuiteAesGcm1281Audio,
    E_Message_CryptoSuiteAesGcm1282Audio,
    E_Message_CryptoSuiteAesGcm1281Video,
    E_Message_CryptoSuiteAesGcm1282Video,
    E_Message_CryptoSuiteAesGcm2561Audio,
    E_Message_CryptoSuiteAesGcm2562Audio,
    E_Message_CryptoSuiteAesGcm2561Video,
    E_Message_CryptoSuiteAesGcm2562Video,
} MessageCompType;

class SendingMessage
{
public:
    SendingMessage(scenario* msg_scenario, const char* msg, bool skip_sanity = false);
    ~SendingMessage();

    struct MessageComponent *getComponent(int);
    int numComponents();

    const char *getMethod();
    int getCode();

    bool isResponse();
    bool isAck();
    bool isCancel();

    static void parseAuthenticationKeyword(scenario *msg_scenario, struct MessageComponent *dst, char *keyword);
    static void freeMessageComponent(struct MessageComponent *comp);
private:
    std::vector <struct MessageComponent *> messageComponents;

    /* None for a response, or a message parsed without its sanity check */
    std::optional<std::string> method;
    int code = 0;

    bool ack = false;
    bool cancel = false;
    bool response = false;

    scenario *msg_scenario = nullptr;

    // Get parameters from a [keyword]
    static void getQuotedParam(char * dest, char * src, int * len);
    static void getHexStringParam(char * dest, char * src, int * len);
    static void getKeywordParam(char * src, const char * param, char * output, bool decode_hex = true);
};

/* Custom Keyword Function Type. */
struct MessageComponent;
class call;
typedef int (*customKeyword)(call *, struct MessageComponent *, char *, int);
/* Custom Keyword Registration Function. */
int registerKeyword(char *keyword, customKeyword fxn);

struct MessageComponent {
    MessageCompType type;
    std::string literal;
    int offset;
    int varId;
    /* Field Substitution. */
    struct {
        std::string filename;
        int field;
        SendingMessage *line;
    } field_param;
    union u {
        /* Authentication Parameters. */
        struct {
            SendingMessage *auth_user;
            SendingMessage *auth_pass;
            SendingMessage *aka_OP;
            SendingMessage *aka_AMF;
            SendingMessage *aka_K;
        } auth_param;
        SendingMessage *filename;
        customKeyword fxn;
    } comp_param;
};

#endif
