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
 *           Marc LAMBERTON
 *           Olivier JACQUES
 *           Herve PELLAN
 *           David MANSUTTI
 *           Francois-Xavier Kowalski
 *           Gerard Lyonnaz
 *           From Hewlett Packard Company.
 *           F. Tarek Rogers
 *           Peter Higginson
 *           Vincent Luba
 *           Shriram Natarajan
 *           Guillaume Teissier from FTR&D
 *           Clement Chen
 *           Wolfgang Beck
 *           Charles P Wright from IBM Research
 */
#include "sipp.hpp"

class CallGenerationTask *CallGenerationTask::instance = nullptr;
unsigned long CallGenerationTask::calls_since_last_rate_change = 0;
unsigned long CallGenerationTask::last_rate_change_time = 0;
bool CallGenerationTask::ramping = false;

void CallGenerationTask::initialize()
{
    assert(!instance);
    instance = new CallGenerationTask();
    ramping = users >= 0 && rate_set;
}

CallGenerationTask::CallGenerationTask()
{
    setRunning();
}

CallGenerationTask::~CallGenerationTask()
{
    instance = nullptr;
}

void CallGenerationTask::dump()
{
    WARNING("Uniform rate call generation task: %f", rate);
}

unsigned int CallGenerationTask::wake()
{
    int retval;
    if (paused || (users >= 0 && !ramping)) {
        // When paused or when we're doing user-based rather than
        // rate-based calls (and no longer ramping up to the users),
        // return a sentinel value to indicate that this task should
        // wait forever before rescheduling.
        retval = DONT_RESCHEDULE;
    } else {
        float ms_per_call = rate_period_ms/MAX(rate, 1);
        /* We need to compute when the next call is going to be
         * opened. The current time is the time when the rate last
         * changed, plus the number of calls since then multiplied by
         * the number of milliseconds between each call.
         *
         * We then add the number of milliseconds between each call to that
         * figure. */

        retval = (unsigned long) last_rate_change_time +
            (calls_since_last_rate_change * ms_per_call) + ms_per_call;

        /* On startup, when last_rate_change_time is 0, this
        calculation can be 0 (if we're opening multiple calls per ms).
        But 0 indicates that we should wait forever, so avoid that and
        return 1 instead. */
        if (retval == 0 /* DONT_RESCHEDULE */) {
            retval = 1;
        }
    }
    return retval;
}

/* The calls to open now to keep to the rate. */
int CallGenerationTask::rate_calls_to_open()
{
    float calls_per_ms = rate/rate_period_ms;
    unsigned int ms_since_last_rate_change = clock_tick - last_rate_change_time;
    unsigned int expected_total_calls = ms_since_last_rate_change * calls_per_ms;
    return expected_total_calls - calls_since_last_rate_change;
}

bool CallGenerationTask::run()
{
    int calls_to_open = 0;

    if (quitting) {
        delete this;
        return false;
    }

    if (paused) {
        setPaused();
        return true;
    }

    unsigned long long current_calls = main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall);
    unsigned long long total_calls = main_scenario->stats->GetStat(CStat::CPT_C_IncomingCallCreated) + main_scenario->stats->GetStat(CStat::CPT_C_OutgoingCallCreated);

    if (users >= 0) {
        calls_to_open = users - current_calls;
        if (ramping) {
            calls_to_open = std::min(calls_to_open, rate_calls_to_open());
        }
    } else {
        calls_to_open = rate_calls_to_open();
    }

    if (total_calls + calls_to_open > stop_after) {
        calls_to_open = stop_after - total_calls;
    }

    /* We base our scheduling on the number of calls made since the last rate
     * change, but if we reduce the number of calls we open in order to keep
     * within the limit, that throws this calculation off and brings CPU% up to
     * 100%. To avoid this, we increment calls_since_last_rate_change here. */

    calls_since_last_rate_change += calls_to_open;

    if (open_calls_allowed && (current_calls + calls_to_open > open_calls_allowed)) {
        calls_to_open = open_calls_allowed - current_calls;
    }

    if (calls_to_open <= 0) {
        calls_to_open = 0;
    }

    unsigned int start_clock = getmilliseconds();


    while(calls_to_open--) {
        /* Associate a user with this call, if we are in users mode. */
        int userid = 0;
        if (users >= 0) {
            userid = freeUsers.back();
            freeUsers.pop_back();
        }

        // Adding a new outgoing call
        main_scenario->stats->computeStat(CStat::E_CREATE_OUTGOING_CALL);
        struct sockaddr_storage *dest = use_remote_sending_addr ? &remote_sending_sockaddr : &remote_sockaddr;
        /* -round_robin: the remote host's next address. */
        remote_address *remote = nullptr;
        if (remote_addresses.size() > 1) {
            static size_t next_remote = 0;
            remote = &remote_addresses[next_remote++ % remote_addresses.size()];
            if (!use_remote_sending_addr) {
                dest = &remote->addr;
            }
        }
        call* call_ptr = call::add_call(userid, local_ip_is_ipv6, dest, remote);
        if(!call_ptr) {
            ERROR("Out of memory allocating call!");
        }

        outbound_congestion = false;

        if (!multisocket) {
            switch(transport) {
            case T_UDP:
                call_ptr->associate_socket(main_socket);
                main_socket->ss_count++;
                break;
            case T_TCP:
            case T_SCTP:
            case T_TLS:
            case T_WS:
            case T_WSS:
                /* None for a 3PCC scenario with only commands. */
                if (tcp_multiplex) {
                    call_ptr->associate_socket(tcp_multiplex);
                    tcp_multiplex->ss_count++;
                }
                break;
            }
        }
        // We shouldn't run for more than 1ms, so as not to tie up the scheduler
        if (getmilliseconds() > start_clock) {
            break;
        }
    }

    /* The ramp ends once the calls are up to the users, not after as
     * many calls as the users: shorter calls end during the ramp. */
    if (ramping && main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall) >= (unsigned long long)users) {
        ramping = false;
    }

    if (calls_to_open <= 0) {
        setPaused();
    } else {
        // We stopped before opening all the calls we needed to so as
        // not to tie up the scheduler - don't pause this task, so
        // that it gets rescheduled ASAP and can continue.
    }

    // Quit after asked number of calls is reached
    if (total_calls >= stop_after) {
        if (!quitting) {
            quitting = 1;
        }
        return false;
    }

    return true;
}

void CallGenerationTask::set_paused(bool new_paused)
{
    if (!instance) {
        /* Doesn't do anything, we must be in server mode. */
        return;
    }
    if (new_paused) {
        instance->setPaused();
    } else {
        instance->setRunning();
        if (users >= 0) {
            set_users(users);
        } else {
            set_rate(rate);
        }
    }
    paused = new_paused;
}

void CallGenerationTask::set_rate(double new_rate)
{
    if (!instance) {
        /* Doesn't do anything, we must be in server mode. */
    }

    rate = new_rate;
    if(rate < 0) {
        rate = 0;
    }

    /* The clock rate_calls_to_open() subtracts it from: a newer reading
     * would wrap the time since the change in the same pass. */
    last_rate_change_time = clock_tick;
    calls_since_last_rate_change = 0;

    if(!open_calls_user_setting) {

        // Calculate the maximum number of open calls from the rate
        // and the call duration, unless the user has set a fixed value.
        int call_duration_min =  main_scenario->duration;

        if (duration > call_duration_min) {
            call_duration_min = duration;
        }

        if (call_duration_min < 1000) {
            call_duration_min = 1000;
        }

        open_calls_allowed = (int)((3.0 * rate * call_duration_min) / (double)rate_period_ms);
        if(!open_calls_allowed) {
            open_calls_allowed = 1;
        }
    }
}

void CallGenerationTask::set_users(int new_users)
{
    if (!instance) {
        /* Doesn't do anything, we must be in server mode. */
        return;
    }

    if (new_users < 0) {
        new_users = 0;
    }
    assert(users >= 0);

    while (users < new_users) {
        int userid;
        if (!retiredUsers.empty()) {
            userid = retiredUsers.back();
            retiredUsers.pop_back();
        } else {
            userid = users + 1;
            userVarMap[userid] = new VariableTable(userVariables);
        }
        freeUsers.push_front(userid);
        users++;
    }

    users = open_calls_allowed = new_users;

    if (rate_set) {
        ramping = main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall) < (unsigned long long)users;
    }

    last_rate_change_time = clock_tick;
    calls_since_last_rate_change = 0;

    assert(open_calls_user_setting);

    instance->setRunning();
}

void CallGenerationTask::free_user(int userId)
{
    if (main_scenario->stats->GetStat(CStat::CPT_C_CurrentCall) > open_calls_allowed) {
        retiredUsers.push_front(userId);
    } else {
        freeUsers.push_front(userId);
        /* Wake up the call creation thread. */
        if (instance) {
            instance->setRunning();
        }
    }
}

#ifdef GTEST
#include "gtest/gtest.h"

class CallGenerationTaskTest : public ::testing::Test
{
protected:
    unsigned long saved_clock = clock_tick;
    double saved_rate = rate;
    int saved_period = rate_period_ms;
    unsigned int saved_allowed = open_calls_allowed;

    void TearDown() override
    {
        clock_tick = saved_clock;
        rate = saved_rate;
        rate_period_ms = saved_period;
        open_calls_allowed = saved_allowed;
        CallGenerationTask::last_rate_change_time = 0;
        CallGenerationTask::calls_since_last_rate_change = 0;
    }

    static int calls_to_open()
    {
        return CallGenerationTask::rate_calls_to_open();
    }
};

/* The clock moves on during a pass of the scheduler, but clock_tick
 * stays: no time has passed since a rate change in the same pass. */
TEST_F(CallGenerationTaskTest, rate_change_late_in_a_pass)
{
    update_clock_tick();
    while (getmilliseconds() <= clock_tick) {
        usleep(500);
    }
    rate_period_ms = 2000;
    CallGenerationTask::set_rate(2);
    EXPECT_EQ(0, calls_to_open());

    clock_tick += 1000;
    EXPECT_EQ(1, calls_to_open());
}
#endif // GTEST
