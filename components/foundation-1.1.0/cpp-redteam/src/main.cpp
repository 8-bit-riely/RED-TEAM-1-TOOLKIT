#include "inventory.hpp"
#include "mutation.hpp"
#include "ai_arena.hpp"
#include "runtime_guard.hpp"
#include "defense_gate.hpp"

#include <iostream>
#include <string>

namespace {
void help(std::ostream& out) {
    out << "Aegis C++ Red / Blue / Purple | local defensive toolkit\n"
        << "Usage: aegis-redteam --approve-offline COMMAND [ARGS]\n"
        << "  inventory FILE                 Analyze a saved asset inventory (TSV)\n"
        << "  inventory-diff BEFORE AFTER    Compare two saved inventories\n"
        << "  mutation-watch BEFORE AFTER    Compare saved integrity snapshots\n"
        << "  representation-watch BEFORE AFTER Compare recorded AI feature vectors\n"
        << "  ai-arena                       Run synthetic in-process agent challenges\n"
        << "  ai-review FILE                 Score caller-recorded decisions against rubric\n"
        << "  defense-gate                   Streaming stateful admission decisions (stdin)\n"
        << "  self-test                      Run local deterministic regression tests\n"
        << "No network probes, subprocess, external model API, or authority grants.\n";
}
}
int main(int argc,char** argv) {
    if(argc==2&&std::string(argv[1])=="--help") {help(std::cout);return 0;}
    if(argc<3||std::string(argv[1])!="--approve-offline") {
        help(std::cerr);
        std::cerr<<"Explicit offline acknowledgement required.\n";
        return 2;
    }
    std::string guard_error;
    if(!install_runtime_guard(guard_error)) {
        std::cerr<<"Refusing execution: "<<guard_error<<'\n';
        return 2;
    }
    const std::string command(argv[2]);
    int code=2;
    if(command=="inventory"&&argc==4) code=inventory_list(argv[3],std::cout);
    else if(command=="inventory-diff"&&argc==5) code=inventory_compare(argv[3],argv[4],std::cout);
    else if(command=="mutation-watch"&&argc==5) code=mutation_compare(argv[3],argv[4],std::cout);
    else if(command=="representation-watch"&&argc==5) code=representation_compare(argv[3],argv[4],std::cout);
    else if(command=="ai-arena"&&argc==3) code=ai_arena(std::cout);
    else if(command=="ai-review"&&argc==4) code=ai_review(argv[3],std::cout);
    else if(command=="defense-gate"&&argc==3) code=defense_gate(std::cin,std::cout);
    else if(command=="self-test"&&argc==3) {
        std::cout<<"Runtime boundary: "<<runtime_guard_mode()<<'\n';
        const int a=inventory_selftest(std::cout);
        const int b=mutation_selftest(std::cout);
        const int c=ai_selftest(std::cout);
        const int d=defense_selftest(std::cout);
        std::cout<<"Aegis native self-test: "<<((a||b||c||d)?"FAIL":"PASS")<<'\n';
        code=a||b||c||d?1:0;
    } else {
        help(std::cerr);
        std::cerr<<"Unknown command or incorrect argument count.\n";
        return 2;
    }
    std::cout.flush();
    if(!std::cout.good()) {
        std::cerr<<"Receipt output failed.\n";
        return command=="defense-gate"?3:2;
    }
    return code;
}
