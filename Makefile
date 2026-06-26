CXX      = g++
CXXFLAGS = -std=c++11 -Wall -Wextra -Wpedantic
TARGET   = firewall
SRCS     = Source.cpp Functions.cpp

all: $(TARGET)

$(TARGET): $(SRCS) Functions.h
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS)

clean:
	rm -f $(TARGET) *.o result.dat firewall.log

run: all
	./$(TARGET) rules.txt TrafficData.txt

.PHONY: all clean run
